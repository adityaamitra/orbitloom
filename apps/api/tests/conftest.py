"""API test fixtures. Fake data only (CLAUDE.md)."""

from functools import partial

import pytest
from fastapi.testclient import TestClient

from lifeguard.testing import SoftAuthenticator
from orbitloom_api.main import create_app
from orbitloom_api.settings import Settings

RP_ID = "orbit-mac.example.ts.net"
ORIGIN = f"https://{RP_ID}"
GOOD_HEADERS = {"Origin": ORIGIN, "X-Orbitloom-Request": "1"}


class FakeClock:
    def __init__(self) -> None:
        from datetime import UTC, datetime

        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.now

    def advance(self, **kw) -> None:
        from datetime import timedelta

        self.now += timedelta(**kw)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(rp_id=RP_ID, db_path=tmp_path / "orbitloom.sqlite3")


@pytest.fixture
def app(settings, clock):
    return create_app(settings, clock=clock)


@pytest.fixture
def client(app) -> TestClient:
    """A browser on the right origin: HTTPS base URL (so __Host- cookies work) and the
    Origin + custom headers every unsafe request must carry."""
    return TestClient(app, base_url=ORIGIN, headers=GOOD_HEADERS)


@pytest.fixture
def raw_client(app) -> TestClient:
    """No default headers: for testing what the middleware rejects."""
    return TestClient(app, base_url=ORIGIN)


@pytest.fixture
def authenticator_factory():
    return partial(SoftAuthenticator, RP_ID)


@pytest.fixture
def credentials(app, settings, clock):
    from lifeguard.approvals.credentials import CredentialStore

    return CredentialStore(settings.db_path, clock=clock)


@pytest.fixture
def enrol(client, credentials, authenticator_factory):
    """Enrol a new passkey for user_id through the API; returns the authenticator."""

    def _enrol(user_id: str = "owner", label: str = "iPhone"):
        code = credentials.issue_enrollment_code(user_id)
        start = client.post("/auth/enroll/options", json={"user_id": user_id, "code": code})
        assert start.status_code == 200, start.text
        authenticator = authenticator_factory()
        done = client.post(
            "/auth/enroll/verify",
            json={
                "challenge_id": start.json()["challenge_id"],
                "credential": authenticator.register(start.json()["publicKey"]),
                "label": label,
            },
        )
        assert done.status_code == 201, done.text
        return authenticator

    return _enrol


@pytest.fixture
def login(client, b64):
    """Sign in with an authenticator through the API; returns the response."""

    def _login(authenticator, **assertion_kwargs):
        start = client.post("/auth/login/options", json={})
        assert start.status_code == 200, start.text
        challenge = b64[1](start.json()["publicKey"]["challenge"])
        return client.post(
            "/auth/login/verify",
            json={
                "challenge_id": start.json()["challenge_id"],
                "credential": authenticator.assertion(challenge, **assertion_kwargs),
            },
        )

    return _login


@pytest.fixture
def b64():
    from lifeguard.testing import b64u, unb64u

    return b64u, unb64u
