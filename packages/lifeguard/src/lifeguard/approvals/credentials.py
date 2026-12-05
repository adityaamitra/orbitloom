"""Passkey credentials, enrolment codes and registration challenges (SQLite).

Enrolment (decision 0001, option A): every registration needs a single-use code
issued locally on the Mac (`python -m lifeguard enroll-code`). Codes are stored only
as SHA-256 hashes. A registration challenge is consumed before its response is
verified, so a failed attempt cannot be retried with the same challenge.

This module stores and looks things up; WebAuthn verification lives in
`lifeguard.approvals.webauthn`.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path

from lifeguard.approvals import _db

__all__ = [
    "ENROLLMENT_CODE_TTL",
    "MAX_ENROLLMENT_CODE_TTL",
    "REGISTRATION_TTL",
    "CredentialRecord",
    "CredentialStore",
    "EnrollmentRejected",
    "EnrollmentRejection",
    "RegistrationChallenge",
]

ENROLLMENT_CODE_TTL = timedelta(minutes=10)
MAX_ENROLLMENT_CODE_TTL = timedelta(minutes=60)
REGISTRATION_TTL = timedelta(minutes=5)

# Crockford base32 (no I, L, O, U): 12 characters = 60 bits, shown as XXXX-XXXX-XXXX.
_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CODE_LENGTH = 12
_USER_HANDLE_BYTES = 32
_CHALLENGE_BYTES = 32

SCHEMA = """
CREATE TABLE IF NOT EXISTS webauthn_users (
    user_id     TEXT PRIMARY KEY,
    user_handle BLOB NOT NULL UNIQUE CHECK (length(user_handle) = 32)
) STRICT;

CREATE TABLE IF NOT EXISTS credentials (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES webauthn_users (user_id),
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL CHECK (sign_count >= 0),
    backed_up     INTEGER NOT NULL CHECK (backed_up IN (0, 1)),
    device_type   TEXT NOT NULL,
    label         TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
) STRICT;

CREATE INDEX IF NOT EXISTS credentials_by_user ON credentials (user_id);

CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash     TEXT PRIMARY KEY CHECK (length(code_hash) = 64),
    user_id       TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    used_at_ms    INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS registration_challenges (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL,
    challenge      BLOB NOT NULL UNIQUE CHECK (length(challenge) = 32),
    created_at_ms  INTEGER NOT NULL,
    expires_at_ms  INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    consumed_at_ms INTEGER
) STRICT;
"""


class EnrollmentRejection(StrEnum):
    INVALID_CODE = "invalid_code"  # unknown, used, expired or for another user: one reason
    CHALLENGE_INVALID = "challenge_invalid"
    MALFORMED = "malformed"
    CROSS_ORIGIN = "cross_origin"
    VERIFICATION_FAILED = "verification_failed"
    DUPLICATE_CREDENTIAL = "duplicate_credential"


class EnrollmentRejected(Exception):
    def __init__(self, reason: EnrollmentRejection, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class CredentialRecord:
    id: str  # base64url credential ID
    user_id: str
    public_key: bytes
    sign_count: int
    backed_up: bool
    device_type: str
    label: str
    created_at: datetime
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class RegistrationChallenge:
    challenge_id: str
    challenge: bytes
    user_handle: bytes
    exclude_credential_ids: tuple[str, ...]


def _normalize_code(code: str) -> str | None:
    if not isinstance(code, str):
        return None
    cleaned = code.replace("-", "").replace(" ", "").upper()
    if len(cleaned) != _CODE_LENGTH or any(c not in _CODE_ALPHABET for c in cleaned):
        return None
    return cleaned


def _hash_code(normalized: str) -> str:
    return hashlib.sha256(b"orbitloom.enrollment.v1\x00" + normalized.encode()).hexdigest()


def _record(row: tuple) -> CredentialRecord:
    cid, user_id, public_key, sign_count, backed_up, device_type, label, created, revoked = row
    return CredentialRecord(
        id=cid,
        user_id=user_id,
        public_key=public_key,
        sign_count=sign_count,
        backed_up=bool(backed_up),
        device_type=device_type,
        label=label,
        created_at=_db.from_ms(created),
        revoked_at=None if revoked is None else _db.from_ms(revoked),
    )


_SELECT = (
    "SELECT id, user_id, public_key, sign_count, backed_up, device_type, label, "
    "created_at_ms, revoked_at_ms FROM credentials"
)


class CredentialStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] = _db.utcnow) -> None:
        self._path = str(path)
        self._clock = clock

    def now(self) -> datetime:
        return self._clock()

    def _now_ms(self) -> int:
        return _db.to_ms(self._clock())

    def init(self) -> None:
        with _db.connect(self._path) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    # -- enrolment codes -------------------------------------------------------

    def issue_enrollment_code(self, user_id: str, *, ttl: timedelta = ENROLLMENT_CODE_TTL) -> str:
        if not user_id:
            raise ValueError("user_id is required")
        if not (timedelta(0) < ttl <= MAX_ENROLLMENT_CODE_TTL):
            raise ValueError(f"ttl must be in (0, {MAX_ENROLLMENT_CODE_TTL}]")
        raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(_CODE_LENGTH))
        now = self._now_ms()
        with _db.transaction(self._path) as conn:
            conn.execute(
                "INSERT INTO enrollment_codes (code_hash, user_id, created_at_ms, expires_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (_hash_code(raw), user_id, now, now + ttl // timedelta(milliseconds=1)),
            )
        return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"

    def start_registration(
        self, user_id: str, code: str, *, ttl: timedelta = REGISTRATION_TTL
    ) -> RegistrationChallenge:
        """Consume an enrolment code and issue a registration challenge, atomically."""
        normalized = _normalize_code(code)
        if not user_id or normalized is None:
            raise EnrollmentRejected(EnrollmentRejection.INVALID_CODE)
        now = self._now_ms()
        challenge_id = secrets.token_urlsafe(16)
        challenge = secrets.token_bytes(_CHALLENGE_BYTES)
        with _db.transaction(self._path) as conn:
            used = conn.execute(
                "UPDATE enrollment_codes SET used_at_ms = ? "
                "WHERE code_hash = ? AND user_id = ? AND used_at_ms IS NULL AND expires_at_ms > ?",
                (now, _hash_code(normalized), user_id, now),
            )
            if used.rowcount != 1:
                raise EnrollmentRejected(EnrollmentRejection.INVALID_CODE)
            handle = self._user_handle(conn, user_id, create=True)
            conn.execute(
                "INSERT INTO registration_challenges "
                "(id, user_id, challenge, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?)",
                (challenge_id, user_id, challenge, now, now + ttl // timedelta(milliseconds=1)),
            )
            exclude = tuple(
                row[0]
                for row in conn.execute(
                    "SELECT id FROM credentials WHERE user_id = ? AND revoked_at_ms IS NULL "
                    "ORDER BY created_at_ms",
                    (user_id,),
                )
            )
        return RegistrationChallenge(challenge_id, challenge, handle, exclude)

    def consume_registration_challenge(self, challenge_id: str) -> tuple[str, bytes]:
        """Mark a registration challenge used and return (user_id, challenge)."""
        now = self._now_ms()
        with _db.transaction(self._path) as conn:
            row = conn.execute(
                "UPDATE registration_challenges SET consumed_at_ms = ? "
                "WHERE id = ? AND consumed_at_ms IS NULL AND expires_at_ms > ? "
                "RETURNING user_id, challenge",
                (now, challenge_id, now),
            ).fetchone()
        if row is None:
            raise EnrollmentRejected(EnrollmentRejection.CHALLENGE_INVALID)
        return row[0], row[1]

    # -- users and credentials ---------------------------------------------------

    @staticmethod
    def _user_handle(conn: sqlite3.Connection, user_id: str, *, create: bool) -> bytes:
        row = conn.execute(
            "SELECT user_handle FROM webauthn_users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if row is not None:
            return row[0]
        if not create:
            raise LookupError("unknown user")
        handle = secrets.token_bytes(_USER_HANDLE_BYTES)  # random: never derived from user_id
        conn.execute(
            "INSERT INTO webauthn_users (user_id, user_handle) VALUES (?, ?)", (user_id, handle)
        )
        return handle

    def user_handle(self, user_id: str) -> bytes | None:
        with _db.connect(self._path) as conn:
            try:
                return self._user_handle(conn, user_id, create=False)
            except LookupError:
                return None

    def add_credential(self, record: CredentialRecord) -> None:
        try:
            with _db.transaction(self._path) as conn:
                conn.execute(
                    "INSERT INTO credentials (id, user_id, public_key, sign_count, backed_up, "
                    "device_type, label, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        record.id,
                        record.user_id,
                        record.public_key,
                        record.sign_count,
                        1 if record.backed_up else 0,
                        record.device_type,
                        record.label,
                        _db.to_ms(record.created_at),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise EnrollmentRejected(EnrollmentRejection.DUPLICATE_CREDENTIAL) from exc

    def get(self, credential_id: str) -> CredentialRecord | None:
        with _db.connect(self._path) as conn:
            row = conn.execute(f"{_SELECT} WHERE id = ?", (credential_id,)).fetchone()
        return None if row is None else _record(row)

    def list_credentials(
        self, user_id: str | None = None, *, include_revoked: bool = False
    ) -> list[CredentialRecord]:
        clauses, params = [], []
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        if not include_revoked:
            clauses.append("revoked_at_ms IS NULL")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with _db.connect(self._path) as conn:
            rows = conn.execute(f"{_SELECT}{where} ORDER BY created_at_ms, id", params).fetchall()
        return [_record(r) for r in rows]

    def revoke(self, credential_id: str) -> None:
        with _db.transaction(self._path) as conn:
            cur = conn.execute(
                "UPDATE credentials SET revoked_at_ms = ? WHERE id = ? AND revoked_at_ms IS NULL",
                (self._now_ms(), credential_id),
            )
            if cur.rowcount != 1:
                raise LookupError("no active credential with that id")

    def update_sign_count(self, credential_id: str, *, expected: int, new: int) -> bool:
        """Compare-and-set the signature counter. False if it changed concurrently."""
        with _db.transaction(self._path) as conn:
            cur = conn.execute(
                "UPDATE credentials SET sign_count = ? "
                "WHERE id = ? AND sign_count = ? AND revoked_at_ms IS NULL",
                (new, credential_id, expected),
            )
            return cur.rowcount == 1
