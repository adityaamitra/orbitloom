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

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import struct  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

RP_ID = "orbit-mac.example.ts.net"
ORIGIN = f"https://{RP_ID}"
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT = 0x01, 0x04, 0x08, 0x10, 0x40


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftAuthenticator:
    """A software platform authenticator shaped like an iCloud Keychain passkey:
    ES256, 'none' attestation, backup-eligible and backed up, counter 0."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(20)
        self.sign_count = 0
        self.user_handle: bytes | None = None

    @property
    def id(self) -> str:
        return b64u(self.credential_id)

    def _cose_key(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
        )

    @staticmethod
    def _client_data(kind, challenge, origin, cross_origin, extra) -> bytes:
        data = {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": cross_origin}
        data.update(extra or {})
        return json.dumps(data).encode()

    def register(
        self,
        options: dict,
        *,
        uv: bool = True,
        origin: str = ORIGIN,
        rp_id: str = RP_ID,
        cross_origin: bool = False,
        kind: str = "webauthn.create",
        challenge: str | None = None,
        client_extra: dict | None = None,
    ) -> dict:
        self.user_handle = unb64u(options["user"]["id"])
        cdj = self._client_data(
            kind, challenge or options["challenge"], origin, cross_origin, client_extra
        )
        flags = FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT | (FLAG_UV if uv else 0)
        auth = hashlib.sha256(rp_id.encode()).digest() + bytes([flags])
        auth += struct.pack(">I", self.sign_count) + b"\0" * 16
        auth += struct.pack(">H", len(self.credential_id)) + self.credential_id + self._cose_key()
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(cdj),
                "attestationObject": b64u(att),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }

    def assertion(
        self,
        challenge: bytes,
        *,
        uv: bool = True,
        up: bool = True,
        origin: str = ORIGIN,
        rp_id: str = RP_ID,
        cross_origin: bool = False,
        kind: str = "webauthn.get",
        sign_count: int | None = None,
        user_handle: bytes | None | str = "default",
        client_extra: dict | None = None,
    ) -> dict:
        cdj = self._client_data(kind, b64u(challenge), origin, cross_origin, client_extra)
        flags = FLAG_BE | FLAG_BS | (FLAG_UP if up else 0) | (FLAG_UV if uv else 0)
        count = self.sign_count if sign_count is None else sign_count
        auth = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", count)
        sig = self.key.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        response = {
            "clientDataJSON": b64u(cdj),
            "authenticatorData": b64u(auth),
            "signature": b64u(sig),
        }
        handle = self.user_handle if user_handle == "default" else user_handle
        if handle is not None:
            response["userHandle"] = b64u(handle)
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }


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
    return SoftAuthenticator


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
        authenticator = SoftAuthenticator()
        record = verifier.finish_registration(
            start.challenge_id, authenticator.register(start.options), label=label
        )
        return authenticator, record

    return _enrol
