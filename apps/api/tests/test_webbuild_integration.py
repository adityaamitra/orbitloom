"""Integration: the real Next.js export, served through the real app.

Runs only when ORBITLOOM_TEST_WEB_DIR points at a build (the CI `integration` job
builds apps/web first). Catches Next.js upgrades that change the inline scripts or
asset layout in ways the synthetic tests would miss.
"""

import os
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from orbitloom_api.main import create_app
from orbitloom_api.settings import Settings

WEB_DIR = os.environ.get("ORBITLOOM_TEST_WEB_DIR")
pytestmark = [
    pytest.mark.webbuild,
    pytest.mark.skipif(not WEB_DIR, reason="set ORBITLOOM_TEST_WEB_DIR to a web build"),
]
RP = "orbit-mac.example.ts.net"
PAGES = ["/", "/login", "/enroll", "/approve", "/execution", "/assistant", "/devices", "/flows"]


class _Refs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_scripts = 0
        self.refs: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.refs.append(a["src"])
            else:
                self.inline_scripts += 1
        if (
            tag == "link"
            and a.get("href")
            and a.get("rel") in {"stylesheet", "manifest", "icon", "apple-touch-icon", "preload"}
        ):
            self.refs.append(a["href"])


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    settings = Settings(
        rp_id=RP, db_path=tmp_path_factory.mktemp("db") / "db.sqlite3", web_dir=Path(WEB_DIR or ".")
    )
    return TestClient(create_app(settings), base_url=f"https://{RP}")


@pytest.mark.parametrize("path", PAGES)
def test_every_page_is_served_with_hashes_for_all_its_inline_scripts(client, path):
    r = client.get(path)
    assert r.status_code == 200, path
    parser = _Refs()
    parser.feed(r.text)
    csp = r.headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    script_src = next(d for d in csp.split("; ") if d.startswith("script-src "))
    assert len(re.findall(r"'sha256-[A-Za-z0-9+/=]+'", script_src)) == parser.inline_scripts > 0


@pytest.mark.parametrize("path", PAGES)
def test_every_referenced_asset_is_servable(client, path):
    parser = _Refs()
    parser.feed(client.get(path).text)
    assert parser.refs, path
    for ref in parser.refs:
        assert ref.startswith("/") and not ref.startswith("//"), ref
        r = client.get(ref.split("?")[0])
        assert r.status_code == 200, f"{path} -> {ref}"


@pytest.mark.parametrize(
    ("path", "content_type"),
    [
        ("/manifest.webmanifest", "application/manifest+json"),
        ("/icon-192.png", "image/png"),
        ("/icon-512.png", "image/png"),
        ("/apple-touch-icon.png", "image/png"),
    ],
)
def test_home_screen_assets(client, path, content_type):
    r = client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(content_type)


def test_next_error_pages_are_not_served(client):
    for path in ("/404", "/_not-found"):
        assert client.get(path).json() == {"error": "not_found"}
