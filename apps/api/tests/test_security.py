"""Transport-level protections (blueprint 04): strict headers, CSRF, JSON-only, size
limits, no telemetry. These run before routing, so they cover unknown paths too."""

from datetime import timedelta

import pytest

from orbitloom_api.ratelimit import RateLimiter
from orbitloom_api.settings import Settings

CSP_DIRECTIVES = [
    "default-src 'self'",
    "script-src 'self'",
    "connect-src 'self'",
    "img-src 'self'",
    "object-src 'none'",
    "frame-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
]


# --- headers -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/healthz"), ("GET", "/nope"), ("POST", "/nope")]
)
def test_security_headers_on_every_response(client, method, path):
    response = client.request(method, path, json={})
    csp = response.headers["content-security-policy"]
    for directive in CSP_DIRECTIVES:
        assert directive in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    assert response.headers["cache-control"] == "no-store"
    assert "server" not in {k.lower() for k in response.headers if k.lower() == "x-powered-by"}


def test_security_headers_on_rejected_requests(raw_client):
    response = raw_client.post("/healthz", json={})
    assert response.status_code == 403
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


# --- CSRF: exact Origin and a custom header on unsafe methods --------------------


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "https://evil.example",
        "http://orbit-mac.example.ts.net",
        "https://orbit-mac.example.ts.net:8443",
        "https://sub.orbit-mac.example.ts.net",
        "null",
        "https://orbit-mac.example.ts.net.evil.example",
    ],
)
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_unsafe_request_with_wrong_origin_is_rejected(raw_client, origin, method):
    headers = {"X-Orbitloom-Request": "1"}
    if origin is not None:
        headers["Origin"] = origin
    response = raw_client.request(method, "/auth/logout", headers=headers, json={})
    assert response.status_code == 403
    assert response.json() == {"error": "bad_origin"}


@pytest.mark.parametrize("value", [None, "", "0", "true"])
def test_unsafe_request_without_custom_header_is_rejected(raw_client, value):
    headers = {"Origin": "https://orbit-mac.example.ts.net"}
    if value is not None:
        headers["X-Orbitloom-Request"] = value
    response = raw_client.post("/auth/logout", headers=headers, json={})
    assert response.status_code == 403
    assert response.json() == {"error": "missing_request_header"}


def test_safe_methods_do_not_need_origin(raw_client):
    assert raw_client.get("/healthz").status_code == 200


# --- JSON only, bounded size -----------------------------------------------------


@pytest.mark.parametrize(
    "content_type",
    [None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"],
)
def test_non_json_bodies_are_rejected(client, content_type):
    headers = {} if content_type is None else {"Content-Type": content_type}
    response = client.post("/nope", content=b"{}", headers=headers)
    assert response.status_code == 415
    assert response.json() == {"error": "unsupported_media_type"}


def test_oversized_body_is_rejected_by_content_length(client, settings):
    body = b'{"x": "' + b"a" * settings.max_body_bytes + b'"}'
    response = client.post("/nope", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 413
    assert response.json() == {"error": "body_too_large"}


def test_oversized_streamed_body_is_rejected(client, settings):
    def chunks():
        yield b'{"x": "'
        for _ in range(settings.max_body_bytes // 1024 + 2):
            yield b"a" * 1024
        yield b'"}'

    response = client.post("/nope", content=chunks(), headers={"Content-Type": "application/json"})
    assert response.status_code == 413


# --- telemetry -----------------------------------------------------------------------


def test_fastapi_telemetry_is_disabled(app):
    # FastAPI's enabled() only turns True once a real OpenTelemetry provider exists,
    # so check the configuration itself: every signal off, nothing auto-configured,
    # and every request excluded. (Private attribute: pins our TELEMETRY_OFF.)
    config = app._native_telemetry.config
    for key in ("tracing", "metrics", "logs", "operation_spans", "auto_configure"):
        assert config[key] is False, key
    for scope_type in ("http", "websocket"):
        assert config["exclude"]({"type": scope_type, "path": "/healthz"}) is True


# --- settings and rate limiting -----------------------------------------------------


@pytest.mark.parametrize("rp_id", ["", "https://a.b", "a.b:443", "A.B.ts.net", "localhost"])
def test_settings_reject_bad_rp_id(tmp_path, rp_id):
    with pytest.raises(ValueError):
        Settings(rp_id=rp_id, db_path=tmp_path / "db")


def test_settings_from_env_requires_rp_id_and_db(monkeypatch):
    monkeypatch.delenv("ORBITLOOM_RP_ID", raising=False)
    monkeypatch.delenv("ORBITLOOM_DB", raising=False)
    with pytest.raises(ValueError, match="ORBITLOOM_RP_ID"):
        Settings.from_env()


def test_rate_limiter_blocks_after_limit_and_recovers(clock):
    limiter = RateLimiter(limit=3, window=timedelta(minutes=1), clock=clock)
    assert [limiter.allow() for _ in range(4)] == [True, True, True, False]
    clock.advance(seconds=61)
    assert limiter.allow() is True
