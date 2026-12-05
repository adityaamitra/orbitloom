"""Shared fixtures. Fake data only (CLAUDE.md)."""

import pytest

from lifeguard.registry import ActionArgs, ActionSpec, Registry, RiskLevel


class RunTestsArgs(ActionArgs):
    repository: str
    timeout_seconds: int


class NoArgs(ActionArgs):
    pass


RUN_TESTS = ActionSpec(
    id="repo.run_tests",
    args_model=RunTestsArgs,
    risk=RiskLevel.HIGH,
    adapter="container.test_runner",
    description="Run a repository's test suite in a disposable container.",
)

PING = ActionSpec(
    id="mac.ping",
    args_model=NoArgs,
    risk=RiskLevel.LOW,
    adapter="fake.ping",
    description="No-op used in tests.",
)


@pytest.fixture
def run_tests_spec() -> ActionSpec:
    return RUN_TESTS


@pytest.fixture
def ping_spec() -> ActionSpec:
    return PING


@pytest.fixture
def registry() -> Registry:
    reg = Registry()
    reg.register(RUN_TESTS)
    reg.register(PING)
    return reg


# --- WebAuthn test support ---------------------------------------------------

from datetime import UTC, datetime, timedelta  # noqa: E402
from functools import partial  # noqa: E402

from lifeguard.testing import SoftAuthenticator, b64u, unb64u  # noqa: E402

RP_ID = "orbit-mac.example.ts.net"


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now += timedelta(**kw)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def authenticator_factory():
    return partial(SoftAuthenticator, RP_ID)


@pytest.fixture
def b64():
    """(encode, decode) helpers for base64url."""
    return b64u, unb64u


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "lifeguard.sqlite3"


@pytest.fixture
def credentials(db_path, clock):
    from lifeguard.approvals.credentials import CredentialStore

    store = CredentialStore(db_path, clock=clock)
    store.init()
    return store


@pytest.fixture
def relying_party():
    from lifeguard.approvals.webauthn import RelyingParty

    return RelyingParty(id=RP_ID, name="Orbitloom test")


@pytest.fixture
def verifier(relying_party, credentials):
    from lifeguard.approvals.webauthn import WebAuthnVerifier

    return WebAuthnVerifier(relying_party, credentials)


@pytest.fixture
def enrol(credentials, verifier):
    """Enrol a fresh SoftAuthenticator for a user; returns (authenticator, record)."""

    def _enrol(user_id: str = "user-1", label: str = "iPhone"):
        code = credentials.issue_enrollment_code(user_id)
        start = verifier.begin_registration(user_id, code, user_name=user_id)
        authenticator = SoftAuthenticator(RP_ID)
        record = verifier.finish_registration(
            start.challenge_id, authenticator.register(start.options), label=label
        )
        return authenticator, record

    return _enrol
