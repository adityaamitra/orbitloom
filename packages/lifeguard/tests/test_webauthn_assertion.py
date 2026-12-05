"""Protocol stage 5 (Verify): signature, challenge, origin, RP ID, credential ownership
and user verification (blueprint 03). Decision 0001: counter 0 is normal for synced
passkeys; replay protection comes from the single-use challenge."""

import os
import secrets
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from lifeguard.approvals.binding import bind
from lifeguard.approvals.flow import authorize
from lifeguard.approvals.store import ApprovalStore, ClaimRejected, ClaimRejection
from lifeguard.approvals.webauthn import VerificationFailed, VerificationFailure
from lifeguard.policies import Policy

POLICY = Policy(version="2026-12-05.1", approvable_actions=frozenset({"repo.run_tests"}))
DIGEST = "sha256:" + "ab" * 32


def failed(reason: VerificationFailure, detail: str = ""):
    return pytest.raises(VerificationFailed, match=f"^{reason.value}.*{detail}")


@pytest.fixture
def challenge() -> bytes:
    return secrets.token_bytes(32)


# --- negative ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "detail"),
    [
        ({"origin": "https://evil.example"}, "origin"),
        ({"origin": "http://orbit-mac.example.ts.net"}, "origin"),
        ({"origin": "https://orbit-mac.example.ts.net:8443"}, "origin"),
        ({"rp_id": "evil.example"}, "RP ID"),
        ({"uv": False}, "verif"),
        ({"up": False}, "present"),
        ({"kind": "webauthn.create"}, "type"),
    ],
)
def test_invalid_assertion_is_rejected(enrol, verifier, challenge, kwargs, detail):
    authenticator, _ = enrol()
    with failed(VerificationFailure.INVALID_ASSERTION, detail):
        verifier.verify(
            authenticator.assertion(challenge, **kwargs),
            expected_challenge=challenge,
            user_id="user-1",
        )


def test_wrong_challenge_is_rejected(enrol, verifier, challenge):
    authenticator, _ = enrol()
    with failed(VerificationFailure.INVALID_ASSERTION, "challenge"):
        verifier.verify(
            authenticator.assertion(secrets.token_bytes(32)),
            expected_challenge=challenge,
            user_id="user-1",
        )


def test_bad_signature_is_rejected(enrol, verifier, challenge, authenticator_factory):
    authenticator, _ = enrol()
    impostor = authenticator_factory()
    impostor.credential_id = authenticator.credential_id  # same id, different key
    impostor.user_handle = authenticator.user_handle
    with failed(VerificationFailure.INVALID_ASSERTION, "signature"):
        verifier.verify(
            impostor.assertion(challenge), expected_challenge=challenge, user_id="user-1"
        )


@pytest.mark.parametrize("extra", [{"crossOrigin": True}, {"topOrigin": "https://evil.example"}])
def test_cross_origin_assertion_is_rejected(enrol, verifier, challenge, extra):
    authenticator, _ = enrol()
    with failed(VerificationFailure.CROSS_ORIGIN):
        verifier.verify(
            authenticator.assertion(challenge, client_extra=extra),
            expected_challenge=challenge,
            user_id="user-1",
        )


def test_unknown_credential_is_rejected(verifier, challenge, authenticator_factory):
    stranger = authenticator_factory()
    with failed(VerificationFailure.UNKNOWN_CREDENTIAL):
        verifier.verify(
            stranger.assertion(challenge), expected_challenge=challenge, user_id="user-1"
        )


def test_revoked_credential_is_rejected(enrol, verifier, credentials, challenge):
    authenticator, record = enrol()
    credentials.revoke(record.id)
    with failed(VerificationFailure.REVOKED_CREDENTIAL):
        verifier.verify(
            authenticator.assertion(challenge), expected_challenge=challenge, user_id="user-1"
        )


def test_another_users_credential_is_rejected(enrol, verifier, challenge):
    authenticator, _ = enrol("user-2")
    with failed(VerificationFailure.WRONG_USER):
        verifier.verify(
            authenticator.assertion(challenge), expected_challenge=challenge, user_id="user-1"
        )


def test_user_handle_mismatch_is_rejected(enrol, verifier, challenge):
    authenticator, _ = enrol()
    with failed(VerificationFailure.USER_HANDLE_MISMATCH):
        verifier.verify(
            authenticator.assertion(challenge, user_handle=os.urandom(32)),
            expected_challenge=challenge,
            user_id="user-1",
        )


def test_counter_regression_is_rejected(enrol, verifier, credentials):
    authenticator, record = enrol()
    for count in (5, 6):
        ch = secrets.token_bytes(32)
        verifier.verify(
            authenticator.assertion(ch, sign_count=count), expected_challenge=ch, user_id="user-1"
        )
    ch = secrets.token_bytes(32)
    with failed(VerificationFailure.INVALID_ASSERTION, "sign count"):
        verifier.verify(
            authenticator.assertion(ch, sign_count=3), expected_challenge=ch, user_id="user-1"
        )
    assert credentials.get(record.id).sign_count == 6


def test_stale_counter_update_is_detected(enrol, credentials):
    _, record = enrol()
    assert credentials.update_sign_count(record.id, expected=0, new=1) is True
    assert credentials.update_sign_count(record.id, expected=0, new=2) is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: "not json",
        lambda c: [],
        lambda c: {k: v for k, v in c.items() if k != "rawId"},
        lambda c: {**c, "rawId": 12},
        lambda c: {**c, "response": {**c["response"], "userHandle": "!!not base64!!"}},
        lambda c: {**c, "response": {**c["response"], "clientDataJSON": "!!"}},
        lambda c: {**c, "response": "nope"},
    ],
)
def test_malformed_assertion_is_rejected(enrol, verifier, challenge, mutate):
    authenticator, _ = enrol()
    bad = mutate(authenticator.assertion(challenge))
    with pytest.raises(VerificationFailed) as exc:
        verifier.verify(bad, expected_challenge=challenge, user_id="user-1")
    assert exc.value.reason in {
        VerificationFailure.MALFORMED,
        VerificationFailure.INVALID_ASSERTION,
        VerificationFailure.UNKNOWN_CREDENTIAL,
    }


def test_failed_verification_does_not_touch_the_counter(enrol, verifier, credentials, challenge):
    authenticator, record = enrol()
    with pytest.raises(VerificationFailed):
        verifier.verify(
            authenticator.assertion(challenge, sign_count=9, uv=False),
            expected_challenge=challenge,
            user_id="user-1",
        )
    assert credentials.get(record.id).sign_count == 0


@settings(
    max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    field=st.sampled_from(["authenticatorData", "signature", "clientDataJSON"]),
    position=st.floats(min_value=0, max_value=1, exclude_max=True),
    flip=st.integers(min_value=1, max_value=255),
)
def test_any_flipped_byte_is_rejected(authenticator_factory, b64, field, position, flip):
    from lifeguard.approvals.credentials import CredentialStore
    from lifeguard.approvals.webauthn import RelyingParty, WebAuthnVerifier

    encode, decode = b64
    with tempfile.TemporaryDirectory() as tmp:
        creds = CredentialStore(Path(tmp) / "db.sqlite3")
        creds.init()
        v = WebAuthnVerifier(RelyingParty(id="orbit-mac.example.ts.net", name="t"), creds)
        start = v.begin_registration("user-1", creds.issue_enrollment_code("user-1"), user_name="u")
        authenticator = authenticator_factory()
        v.finish_registration(start.challenge_id, authenticator.register(start.options), label="x")
        challenge = secrets.token_bytes(32)
        assertion = authenticator.assertion(challenge)
        raw = bytearray(decode(assertion["response"][field]))
        raw[int(position * len(raw))] ^= flip
        assertion["response"][field] = encode(bytes(raw))
        with pytest.raises(VerificationFailed):
            v.verify(assertion, expected_challenge=challenge, user_id="user-1")


# --- positive ----------------------------------------------------------------


def test_counter_zero_is_accepted_repeatedly(enrol, verifier):
    authenticator, record = enrol()
    for _ in range(3):
        ch = secrets.token_bytes(32)
        result = verifier.verify(
            authenticator.assertion(ch), expected_challenge=ch, user_id="user-1"
        )
        assert result.credential_id == record.id
        assert result.user_verified is True
        assert result.user_id == "user-1"
        assert result.challenge == ch


def test_assertion_without_user_handle_is_accepted(enrol, verifier, challenge):
    authenticator, _ = enrol()
    verifier.verify(
        authenticator.assertion(challenge, user_handle=None),
        expected_challenge=challenge,
        user_id="user-1",
    )


def test_authentication_options(enrol, verifier, challenge, b64):
    _, record = enrol()
    options = verifier.authentication_options(challenge, credential_ids=[record.id])
    assert options["rpId"] == "orbit-mac.example.ts.net"
    assert options["userVerification"] == "required"
    assert options["challenge"] == b64[0](challenge)
    assert [c["id"] for c in options["allowCredentials"]] == [record.id]


# --- end to end: propose -> bind -> challenge -> passkey -> claim -------------


@pytest.fixture
def approvals(db_path, clock):
    store = ApprovalStore(db_path, policy=POLICY, clock=clock)
    store.init()
    return store


@pytest.fixture
def binding(registry):
    action = registry.parse(
        {"action": "repo.run_tests", "arguments": {"repository": "demo", "timeout_seconds": 60}}
    )
    return bind(action, target="mac.local", policy_version=POLICY.version, snapshot_digest=DIGEST)


def test_end_to_end_approval(enrol, verifier, approvals, binding):
    authenticator, record = enrol()
    ch = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    execution = authorize(
        approvals,
        verifier,
        ch.approval_id,
        binding=binding,
        credential=authenticator.assertion(ch.challenge),
    )
    assert execution.canonical_payload == binding.canonical_bytes()


def test_valid_passkey_cannot_approve_modified_inputs(enrol, verifier, approvals, binding):
    authenticator, record = enrol()
    ch = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    with pytest.raises(ClaimRejected, match=ClaimRejection.FINGERPRINT_MISMATCH.value):
        authorize(
            approvals,
            verifier,
            ch.approval_id,
            binding=replace(binding, target="evil.local"),
            credential=authenticator.assertion(ch.challenge),
        )


def test_replayed_assertion_is_rejected(enrol, verifier, approvals, binding):
    authenticator, record = enrol()
    ch = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    assertion = authenticator.assertion(ch.challenge)
    authorize(approvals, verifier, ch.approval_id, binding=binding, credential=assertion)
    with pytest.raises(ClaimRejected, match=ClaimRejection.ALREADY_CONSUMED.value):
        authorize(approvals, verifier, ch.approval_id, binding=binding, credential=assertion)


def test_other_enrolled_passkey_cannot_approve(enrol, verifier, approvals, binding):
    _, first = enrol(label="iPhone")
    second, _ = enrol(label="Mac")
    ch = approvals.issue_challenge(binding, user_id="user-1", device_id=first.id)
    with pytest.raises(ClaimRejected, match=ClaimRejection.DEVICE_MISMATCH.value):
        authorize(
            approvals,
            verifier,
            ch.approval_id,
            binding=binding,
            credential=second.assertion(ch.challenge),
        )


def test_assertion_for_another_approval_is_rejected(enrol, verifier, approvals, binding):
    authenticator, record = enrol()
    first = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    second = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    with pytest.raises(VerificationFailed, match="challenge"):
        authorize(
            approvals,
            verifier,
            second.approval_id,
            binding=binding,
            credential=authenticator.assertion(first.challenge),
        )


def test_expired_approval_is_rejected_before_verification(
    enrol, verifier, approvals, binding, clock
):
    authenticator, record = enrol()
    ch = approvals.issue_challenge(binding, user_id="user-1", device_id=record.id)
    clock.advance(minutes=6)
    with pytest.raises(ClaimRejected, match=ClaimRejection.EXPIRED.value):
        authorize(
            approvals,
            verifier,
            ch.approval_id,
            binding=binding,
            credential=authenticator.assertion(ch.challenge),
        )
