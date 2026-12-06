"""Serving the static web build (blueprint 04 browser policy).

Each HTML page gets the strict CSP plus a sha256 source for exactly its own inline
scripts: never 'unsafe-inline' or 'unsafe-eval'. Files are loaded into memory at
startup from an allowlist; nothing else on disk is reachable.
"""

import base64
import hashlib
import os

import pytest
from fastapi.testclient import TestClient

from orbitloom_api.main import create_app
from orbitloom_api.settings import Settings
from orbitloom_api.webapp import WebBuild, WebBuildError

RP = "orbit-mac.example.ts.net"
INLINE_A = "(self.__next_f=self.__next_f||[]).push([0])"
INLINE_B = 'self.__next_f.push([1,"0:{\\"x\\":\\"<\\/script>\\"}"])'
PAGE = (
    "<!DOCTYPE html><html><head><meta charset=utf-8>"
    '<link rel="stylesheet" href="/_next/static/css/a.css">'
    '<script src="/_next/static/chunks/a.js" async></script>'
    "</head><body><main>{body}</main>"
    f"<script>{INLINE_A}</script><script>{INLINE_B}</script></body></html>"
)


def sha(script: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'"


def write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode() if isinstance(content, str) else content)


@pytest.fixture
def build(tmp_path):
    root = tmp_path / "out"
    write(root, "index.html", PAGE.replace("{body}", "home"))
    write(root, "login.html", PAGE.replace("{body}", "login"))
    write(root, "index.txt", "0:{}")
    write(root, "_next/static/chunks/a.js", "console.log(1)")
    write(root, "_next/static/css/a.css", "main{color:#fff}")
    write(root, "manifest.webmanifest", '{"name":"Orbitloom"}')
    write(root, "icon-192.png", b"\x89PNG\r\n\x1a\n")
    # Next's error pages use inline styles; they must not be served.
    write(root, "404.html", "<html><style>x{}</style><body style='a'>404</body></html>")
    write(root, "_not-found.html", "<html><style>x{}</style></html>")
    write(root, "_not-found/index.txt", "x")
    write(tmp_path, "secret.txt", "TOP SECRET")
    return root


@pytest.fixture
def web_client(build, tmp_path, clock):
    settings = Settings(rp_id=RP, db_path=tmp_path / "db.sqlite3", web_dir=build)
    return TestClient(create_app(settings, clock=clock), base_url=f"https://{RP}")


# --- CSP ---------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/login"])
def test_pages_get_a_csp_with_exactly_their_inline_script_hashes(web_client, path):
    r = web_client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    csp = r.headers["content-security-policy"]
    directives = {d.split()[0]: d.split()[1:] for d in csp.split("; ")}
    assert directives["script-src"] == ["'self'", sha(INLINE_A), sha(INLINE_B)]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    for name, value in [
        ("default-src", ["'self'"]),
        ("style-src", ["'self'"]),
        ("connect-src", ["'self'"]),
        ("img-src", ["'self'"]),
        ("object-src", ["'none'"]),
        ("frame-src", ["'none'"]),
        ("base-uri", ["'none'"]),
        ("frame-ancestors", ["'none'"]),
        ("form-action", ["'self'"]),
    ]:
        assert directives[name] == value, name
    assert r.headers["cache-control"] == "no-store"


def test_api_responses_keep_the_base_csp(web_client):
    csp = web_client.get("/healthz").headers["content-security-policy"]
    assert "script-src 'self';" in csp
    assert "sha256" not in csp


def test_pages_are_served_from_the_startup_snapshot(web_client, build):
    write(build, "index.html", "<html><script>alert(1)</script></html>")
    r = web_client.get("/")
    assert "home" in r.text and "alert" not in r.text
    assert sha("alert(1)") not in r.headers["content-security-policy"]


def test_inline_script_hash_matches_exact_bytes(tmp_path):
    root = tmp_path / "out"
    write(root, "index.html", "<html><body><script>\n  a( '<b>' );\n</script></body></html>")
    page = WebBuild.load(root).lookup("/")
    assert page.csp_script_hashes == (sha("\n  a( '<b>' );\n"),)


# --- what is (not) served --------------------------------------------------------------


def test_static_assets_are_cached_immutably(web_client):
    r = web_client.get("/_next/static/chunks/a.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")
    assert r.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert "sha256" not in r.headers["content-security-policy"]


@pytest.mark.parametrize(
    ("path", "content_type"),
    [("/manifest.webmanifest", "application/manifest+json"), ("/icon-192.png", "image/png")],
)
def test_other_files_have_the_right_type(web_client, path, content_type):
    r = web_client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(content_type)
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "path",
    [
        "/404",
        "/404.html",
        "/_not-found",
        "/_not-found.html",
        "/_not-found/index.txt",
        "/login.html",
        "/index.html",
        "/nope",
        "/secret.txt",
        "/../secret.txt",
        "/_next/../../secret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e/secret.txt",
        "/_next/static/../../../secret.txt",
        "/_next/static/chunks/",
        "/_next",
    ],
)
def test_unlisted_paths_are_json_404(web_client, path):
    r = web_client.get(path)
    assert r.status_code == 404
    assert r.json() == {"error": "not_found"}
    assert "TOP SECRET" not in r.text


def test_head_works_and_unsafe_methods_do_not(web_client):
    assert web_client.head("/").status_code == 200
    r = web_client.post(
        "/", json={}, headers={"Origin": f"https://{RP}", "X-Orbitloom-Request": "1"}
    )
    assert r.status_code == 405


def test_api_routes_still_win(web_client):
    assert web_client.get("/healthz").json()["status"] == "ok"


def test_without_web_dir_the_api_serves_no_pages(client):
    assert client.get("/").status_code == 404


# --- the loader refuses unsafe builds (fail closed at startup) ------------------------------


@pytest.mark.parametrize(
    ("rel", "content", "reason"),
    [
        (
            "index.html",
            '<html><body><button onclick="x()">x</button></body></html>',
            "event handler",
        ),
        ("index.html", '<html><body><p style="color:red">x</p></body></html>', "style attribute"),
        ("index.html", "<html><head><style>p{}</style></head></html>", "<style>"),
        (
            "index.html",
            '<html><body><a href="javascript:alert(1)">x</a></body></html>',
            "javascript:",
        ),
        (
            "index.html",
            '<html><body><a href=" JaVaScRiPt:alert(1)">x</a></body></html>',
            "javascript:",
        ),
        (
            "index.html",
            '<html><script src="https://cdn.example/x.js"></script></html>',
            "external script",
        ),
        (
            "index.html",
            '<html><script src="//cdn.example/x.js"></script></html>',
            "external script",
        ),
        ("index.html", '<html><base href="https://evil.example/"></html>', "<base>"),
        ("index.html", '<html><iframe src="/x"></iframe></html>', "<iframe>"),
        ("logo.svg", "<svg><script>alert(1)</script></svg>", "file type"),
        ("notes.md", "hi", "file type"),
    ],
)
def test_unsafe_builds_are_refused(tmp_path, rel, content, reason):
    root = tmp_path / "out"
    write(root, "login.html", "<html><body>ok</body></html>")
    write(root, rel, content)
    with pytest.raises(WebBuildError, match=reason):
        WebBuild.load(root)


def test_symlinks_are_refused(tmp_path):
    root = tmp_path / "out"
    write(root, "index.html", "<html></html>")
    write(tmp_path, "secret.txt", "TOP SECRET")
    os.symlink(tmp_path / "secret.txt", root / "leak.txt")
    with pytest.raises(WebBuildError, match="symlink"):
        WebBuild.load(root)


def test_oversized_build_is_refused(tmp_path):
    root = tmp_path / "out"
    write(root, "index.html", "<html></html>")
    write(root, "_next/static/chunks/big.js", b"x" * (WebBuild.MAX_TOTAL_BYTES + 1))
    with pytest.raises(WebBuildError, match="too large"):
        WebBuild.load(root)


def test_missing_build_dir_is_refused(tmp_path):
    with pytest.raises(WebBuildError, match="not a directory"):
        WebBuild.load(tmp_path / "missing")
