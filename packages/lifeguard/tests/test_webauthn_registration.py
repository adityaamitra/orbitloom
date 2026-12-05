"""Passkey enrolment (decision 0001, option A): a single-use code from the Mac is
required, then a WebAuthn registration with user verification."""

import sqlite3

import pytest

from lifeguard.approvals.credentials import (
    ENROLLMENT_CODE_TTL,
    MAX_ENROLLMENT_CODE_TTL,
    REGISTRATION_TTL,
    EnrollmentRejected,
    EnrollmentRejection,
)


def rejected(reason: EnrollmentRejection):
    return pytest.raises(EnrollmentRejected, match=f"^{reason.value}")


def start(credentials, verifier, user="user-1"):
    code = credentials.issue_enrollment_code(user)
    return verifier.begin_registration(user, code, user_name=user)


# --- negative: enrolment codes ----------------------------------------------


def test_unknown_code_is_rejected(verifier):
    with rejected(EnrollmentRejection.INVALID_CODE):
        verifier.begin_registration("user-1", "AAAA-BBBB-CCCC", user_name="user-1")


def test_code_is_single_use(credentials, verifier):
    code = credentials.issue_enrollment_code("user-1")
    verifier.begin_registration("user-1", code, user_name="user-1")
    with rejected(EnrollmentRejection.INVALID_CODE):
        verifier.begin_registration("user-1", code, user_name="user-1")


def test_expired_code_is_rejected(credentials, verifier, clock):
    code = credentials.issue_enrollment_code("user-1")
    clock.advance(seconds=ENROLLMENT_CODE_TTL.total_seconds())
    with rejected(EnrollmentRejection.INVALID_CODE):
        verifier.begin_registration("user-1", code, user_name="user-1")


def test_code_for_another_user_is_rejected(credentials, verifier):
    code = credentials.issue_enrollment_code("user-1")
    with rejected(EnrollmentRejection.INVALID_CODE):
        verifier.begin_registration("user-2", code, user_name="user-2")


def test_a_failed_attempt_does_not_burn_someone_elses_code(credentials, verifier):
    code = credentials.issue_enrollment_code("user-1")
    with rejected(EnrollmentRejection.INVALID_CODE):
        verifier.begin_registration("user-2", code, user_name="user-2")
    verifier.begin_registration("user-1", code, user_name="user-1")


@pytest.mark.parametrize("ttl_s", [0, -1, MAX_ENROLLMENT_CODE_TTL.total_seconds() + 1])
def test_code_ttl_is_bounded(credentials, ttl_s):
    from datetime import timedelta

    with pytest.raises(ValueError, match="ttl"):
        credentials.issue_enrollment_code("user-1", ttl=timedelta(seconds=ttl_s))


def test_codes_are_stored_hashed(credentials, db_path):
    code = credentials.issue_enrollment_code("user-1")
    raw = db_path.read_bytes() + (
        db_path.with_suffix(".sqlite3-wal").read_bytes()
        if db_path.with_suffix(".sqlite3-wal").exists()
        else b""
    )
    assert code.encode() not in raw
    assert code.replace("-", "").encode() not in raw


def test_codes_are_random(credentials):
    codes = {credentials.issue_enrollment_code("user-1") for _ in range(50)}
    assert len(codes) == 50


# --- negative: registration ceremony ----------------------------------------


def test_registration_challenge_is_single_use(credentials, verifier, authenticator_factory):
    s = start(credentials, verifier)
    a = authenticator_factory()
    response = a.register(s.options)
    verifier.finish_registration(s.challenge_id, response, label="iPhone")
    with rejected(EnrollmentRejection.CHALLENGE_INVALID):
        verifier.finish_registration(s.challenge_id, response, label="iPhone")


def test_expired_registration_is_rejected(credentials, verifier, clock, authenticator_factory):
    s = start(credentials, verifier)
    clock.advance(seconds=REGISTRATION_TTL.total_seconds())
    with rejected(EnrollmentRejection.CHALLENGE_INVALID):
        verifier.finish_registration(
            s.challenge_id, authenticator_factory().register(s.options), label="iPhone"
        )


def test_failed_verification_still_burns_the_challenge(
    credentials, verifier, authenticator_factory
):
    s = start(credentials, verifier)
    a = authenticator_factory()
    with rejected(EnrollmentRejection.VERIFICATION_FAILED):
        verifier.finish_registration(s.challenge_id, a.register(s.options, uv=False), label="x")
    with rejected(EnrollmentRejection.CHALLENGE_INVALID):
        verifier.finish_registration(s.challenge_id, a.register(s.options), label="x")


@pytest.mark.parametrize(
    ("kwargs", "detail"),
    [
        ({"uv": False}, "verif"),
        ({"origin": "https://evil.example"}, "origin"),
        ({"rp_id": "evil.example"}, "RP ID"),
        ({"challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "challenge"),
        ({"kind": "webauthn.get"}, "type"),
    ],
)
def test_invalid_registration_is_rejected(
    credentials, verifier, authenticator_factory, kwargs, detail
):
    s = start(credentials, verifier)
    response = authenticator_factory().register(s.options, **kwargs)
    with pytest.raises(EnrollmentRejected, match=detail) as exc:
        verifier.finish_registration(s.challenge_id, response, label="iPhone")
    assert exc.value.reason is EnrollmentRejection.VERIFICATION_FAILED
    assert credentials.list_credentials("user-1") == []


@pytest.mark.parametrize("extra", [{"crossOrigin": True}, {"topOrigin": "https://evil.example"}])
def test_cross_origin_registration_is_rejected(credentials, verifier, authenticator_factory, extra):
    s = start(credentials, verifier)
    response = authenticator_factory().register(s.options, client_extra=extra)
    with rejected(EnrollmentRejection.CROSS_ORIGIN):
        verifier.finish_registration(s.challenge_id, response, label="iPhone")


@pytest.mark.parametrize("response", ["not json", "[]", '{"id": 1}', b"\xff\xfe"])
def test_malformed_registration_is_rejected(credentials, verifier, response):
    s = start(credentials, verifier)
    with rejected(EnrollmentRejection.MALFORMED):
        verifier.finish_registration(s.challenge_id, response, label="iPhone")


def test_duplicate_credential_is_rejected(credentials, verifier, authenticator_factory):
    a = authenticator_factory()
    s1 = start(credentials, verifier)
    verifier.finish_registration(s1.challenge_id, a.register(s1.options), label="iPhone")
    s2 = start(credentials, verifier)
    with rejected(EnrollmentRejection.DUPLICATE_CREDENTIAL):
        verifier.finish_registration(s2.challenge_id, a.register(s2.options), label="again")


@pytest.mark.parametrize("label", ["", "x" * 65, "line\nbreak"])
def test_invalid_label_is_rejected(credentials, verifier, authenticator_factory, label):
    s = start(credentials, verifier)
    with pytest.raises(ValueError, match="label"):
        verifier.finish_registration(
            s.challenge_id, authenticator_factory().register(s.options), label=label
        )


def test_schema_rejects_duplicate_credential_ids(enrol, db_path):
    _, record = enrol()
    with sqlite3.connect(db_path) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO credentials (id, user_id, public_key, sign_count, backed_up, "
            "device_type, label, created_at_ms) VALUES (?, 'u', x'00', 0, 0, 'single_device', "
            "'l', 0)",
            (record.id,),
        )


# --- positive ----------------------------------------------------------------


def test_registration_options_require_resident_key_and_user_verification(credentials, verifier):
    s = start(credentials, verifier)
    o = s.options
    assert o["rp"]["id"] == "orbit-mac.example.ts.net"
    assert o["authenticatorSelection"]["residentKey"] == "required"
    assert o["authenticatorSelection"]["userVerification"] == "required"
    assert o["attestation"] == "none"
    assert o["excludeCredentials"] == []


def test_existing_credentials_are_excluded(credentials, verifier, enrol):
    _, record = enrol()
    s = start(credentials, verifier)
    assert [c["id"] for c in s.options["excludeCredentials"]] == [record.id]


def test_user_handle_is_stable_and_random(credentials, verifier):
    a = start(credentials, verifier, "user-1").options["user"]["id"]
    b = start(credentials, verifier, "user-1").options["user"]["id"]
    c = start(credentials, verifier, "user-2").options["user"]["id"]
    assert a == b != c
    assert "user-1" not in a


def test_successful_registration_stores_a_synced_passkey(enrol, credentials):
    authenticator, record = enrol(label="iPhone 13")
    assert record.id == authenticator.id
    assert record.user_id == "user-1"
    assert record.label == "iPhone 13"
    assert record.backed_up is True
    assert record.device_type == "multi_device"
    assert record.sign_count == 0
    assert record.revoked_at is None
    assert credentials.get(record.id) == record


def test_codes_accept_lowercase_and_missing_dashes(credentials, verifier):
    code = credentials.issue_enrollment_code("user-1")
    verifier.begin_registration("user-1", code.replace("-", "").lower(), user_name="user-1")
