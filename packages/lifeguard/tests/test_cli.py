"""`python -m lifeguard`: local administration on the Mac (decision 0001, option A)."""

import re

import pytest

from lifeguard.__main__ import main

CODE = re.compile(r"\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b")


def run(capsys, *argv) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_enroll_code_prints_a_code_that_works(capsys, db_path, relying_party):
    from lifeguard.approvals.credentials import CredentialStore
    from lifeguard.approvals.webauthn import WebAuthnVerifier

    status, out, _ = run(capsys, "--db", str(db_path), "enroll-code", "--user", "user-1")
    assert status == 0
    (code,) = CODE.findall(out)
    # The CLI uses the real clock, so verify with a real-clock store too.
    verifier = WebAuthnVerifier(relying_party, CredentialStore(db_path))
    verifier.begin_registration("user-1", code, user_name="user-1")


def test_enroll_code_ttl_is_bounded(capsys, db_path):
    status, _, err = run(
        capsys, "--db", str(db_path), "enroll-code", "--user", "u", "--ttl-minutes", "61"
    )
    assert status != 0
    assert "ttl" in err


def test_enroll_code_requires_a_user(capsys, db_path):
    with pytest.raises(SystemExit):
        main(["--db", str(db_path), "enroll-code"])


def test_list_and_revoke(capsys, db_path, enrol):
    _, record = enrol(label="iPhone 13")
    status, out, _ = run(capsys, "--db", str(db_path), "credentials")
    assert status == 0
    assert record.id in out and "iPhone 13" in out

    status, _, _ = run(capsys, "--db", str(db_path), "revoke", record.id)
    assert status == 0
    _, out, _ = run(capsys, "--db", str(db_path), "credentials")
    assert record.id not in out
    _, out, _ = run(capsys, "--db", str(db_path), "credentials", "--all")
    assert record.id in out and "revoked" in out


def test_revoke_unknown_credential_fails(capsys, db_path, credentials):
    status, _, err = run(capsys, "--db", str(db_path), "revoke", "nope")
    assert status != 0
    assert "no active credential" in err


def test_credentials_listing_never_prints_public_keys(capsys, db_path, enrol, b64):
    _, record = enrol()
    _, out, _ = run(capsys, "--db", str(db_path), "credentials")
    assert b64[0](record.public_key) not in out
    assert record.public_key.hex() not in out
