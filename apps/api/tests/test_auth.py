"""Passkey enrolment (decision 0002), passkey sign-in and sessions (blueprint 04:
secure cookies, CSRF protection; a session alone never approves anything)."""

import sqlite3

import pytest

SESSION_COOKIE = "__Host-orbitloom-session"


# --- enrolment -------------------------------------------------------------------


def test_enrolment_with_a_wrong_code_is_rejected(client):
    r = client.post("/auth/enroll/options", json={"user_id": "owner", "code": "AAAA-BBBB-CCCC"})
    assert r.status_code == 403
    assert r.json() == {"error": "invalid_code"}


def test_enrolment_without_user_verification_is_rejected(
    client, credentials, authenticator_factory
):
    code = credentials.issue_enrollment_code("owner")
    start = client.post("/auth/enroll/options", json={"user_id": "owner", "code": code}).json()
    r = client.post(
        "/auth/enroll/verify",
        json={
            "challenge_id": start["challenge_id"],
            "credential": authenticator_factory().register(start["publicKey"], uv=False),
            "label": "iPhone",
        },
    )
    assert r.status_code == 403
    assert r.json() == {"error": "verification_failed"}


def test_enrolment_verify_with_unknown_challenge_is_rejected(client, authenticator_factory):
    r = client.post(
        "/auth/enroll/verify",
        json={"challenge_id": "nope", "credential": {"id": "x"}, "label": "iPhone"},
    )
    assert r.status_code == 403
    assert r.json() == {"error": "challenge_invalid"}


@pytest.mark.parametrize(
    "body",
    [
        {"user_id": "Owner!", "code": "AAAA-BBBB-CCCC"},
        {"user_id": "", "code": "AAAA-BBBB-CCCC"},
        {"user_id": "owner"},
        {"user_id": "owner", "code": "AAAA-BBBB-CCCC", "admin": True},
        {"user_id": "owner", "code": 123},
    ],
)
def test_invalid_enrolment_request_is_rejected_without_echo(client, body):
    r = client.post("/auth/enroll/options", json=body)
    assert r.status_code == 422
    assert r.json() == {"error": "invalid_request"}


def test_enrolment_is_rate_limited(client, settings):
    limit = settings.enroll_rate[0]
    codes = [
        client.post("/auth/enroll/options", json={"user_id": "owner", "code": "AAAA-BBBB-CCCC"})
        for _ in range(limit + 1)
    ]
    assert [c.status_code for c in codes[:limit]] == [403] * limit
    assert codes[limit].status_code == 429
    assert codes[limit].json() == {"error": "rate_limited"}


# --- sign-in ---------------------------------------------------------------------


def test_unknown_passkey_cannot_sign_in(client, login, authenticator_factory):
    r = login(authenticator_factory())
    assert r.status_code == 403
    assert r.json() == {"error": "unknown_credential"}
    assert SESSION_COOKIE not in client.cookies


def test_sign_in_without_user_verification_is_rejected(client, enrol, login):
    r = login(enrol(), uv=False)
    assert r.status_code == 403
    assert r.json() == {"error": "invalid_assertion"}
    assert SESSION_COOKIE not in client.cookies


def test_sign_in_with_the_wrong_challenge_is_rejected(client, enrol, b64):
    authenticator = enrol()
    first = client.post("/auth/login/options", json={}).json()
    second = client.post("/auth/login/options", json={}).json()
    r = client.post(
        "/auth/login/verify",
        json={
            "challenge_id": second["challenge_id"],
            "credential": authenticator.assertion(b64[1](first["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 403
    assert r.json() == {"error": "invalid_assertion"}


def test_login_challenge_is_single_use(client, enrol, b64):
    authenticator = enrol()
    start = client.post("/auth/login/options", json={}).json()
    body = {
        "challenge_id": start["challenge_id"],
        "credential": authenticator.assertion(b64[1](start["publicKey"]["challenge"])),
    }
    assert client.post("/auth/login/verify", json=body).status_code == 200
    r = client.post("/auth/login/verify", json=body)
    assert r.status_code == 403
    assert r.json() == {"error": "challenge_invalid"}


def test_expired_login_challenge_is_rejected(client, enrol, b64, clock):
    authenticator = enrol()
    start = client.post("/auth/login/options", json={}).json()
    clock.advance(minutes=3)
    r = client.post(
        "/auth/login/verify",
        json={
            "challenge_id": start["challenge_id"],
            "credential": authenticator.assertion(b64[1](start["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 403
    assert r.json() == {"error": "challenge_invalid"}


@pytest.mark.parametrize("credential", ["not an object", {"rawId": 5}, {}])
def test_malformed_sign_in_is_rejected(client, credential):
    start = client.post("/auth/login/options", json={}).json()
    r = client.post(
        "/auth/login/verify", json={"challenge_id": start["challenge_id"], "credential": credential}
    )
    assert r.status_code in (403, 422)
    assert SESSION_COOKIE not in client.cookies


def test_sign_in_is_rate_limited(client, settings):
    limit = settings.login_rate[0]
    statuses = [client.post("/auth/login/options", json={}).status_code for _ in range(limit + 1)]
    assert statuses[:limit] == [200] * limit
    assert statuses[limit] == 429


# --- sessions --------------------------------------------------------------------


def test_no_session_is_unauthorized(client):
    r = client.get("/auth/session")
    assert r.status_code == 401
    assert r.json() == {"error": "not_signed_in"}


def test_forged_session_cookie_is_unauthorized(client):
    client.cookies.set(SESSION_COOKIE, "forged-token", domain="orbit-mac.example.ts.net")
    assert client.get("/auth/session").status_code == 401


def test_session_expires(client, enrol, login, clock, settings):
    login(enrol())
    clock.advance(seconds=settings.session_ttl.total_seconds())
    assert client.get("/auth/session").status_code == 401


def test_logout_ends_the_session_server_side(client, enrol, login):
    login(enrol())
    token = client.cookies.get(SESSION_COOKIE)
    assert client.post("/auth/logout", json={}).status_code == 204
    assert client.get("/auth/session").status_code == 401
    client.cookies.set(SESSION_COOKIE, token, domain="orbit-mac.example.ts.net")  # replay
    assert client.get("/auth/session").status_code == 401


def test_revoking_the_passkey_ends_its_sessions(client, enrol, login, credentials):
    login(enrol())
    (record,) = credentials.list_credentials("owner")
    credentials.revoke(record.id)
    assert client.get("/auth/session").status_code == 401


def test_session_cookie_attributes(enrol, login):
    r = login(enrol())
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    attributes = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
    assert {"secure", "httponly", "samesite", "path"} <= attributes
    assert "samesite=strict" in cookie.lower()
    assert "path=/" in cookie.lower()
    assert "domain" not in attributes


def test_session_tokens_are_stored_hashed(client, enrol, login, settings):
    login(enrol())
    token = client.cookies.get(SESSION_COOKIE)
    with sqlite3.connect(settings.db_path) as conn:
        rows = conn.execute("SELECT * FROM sessions").fetchall()
    assert rows
    assert all(token not in str(row) for row in rows)


# --- positive ----------------------------------------------------------------------


def test_enrol_then_sign_in(client, enrol, login, credentials):
    authenticator = enrol(label="iPhone 13")
    r = login(authenticator)
    assert r.status_code == 200
    assert r.json() == {"user_id": "owner", "credential_id": authenticator.id}
    session = client.get("/auth/session").json()
    assert session["user_id"] == "owner"
    assert session["credential_id"] == authenticator.id
    assert [c.label for c in credentials.list_credentials("owner")] == ["iPhone 13"]
