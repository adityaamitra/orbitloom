"""Sessions and passkey ceremony challenges owned by the API.

- Session tokens are 256-bit random values; only their SHA-256 hash is stored.
- A session is bound to the passkey used to sign in, and dies with it if revoked.
- Sign-in and step-up challenges are single use, short-lived and purpose-bound.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path

from orbitloom_api import db

CHALLENGE_TTL = timedelta(minutes=2)

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    token_hash    TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    user_id       TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS ceremony_challenges (
    id             TEXT PRIMARY KEY,
    purpose        TEXT NOT NULL CHECK (purpose IN ('login', 'step_up')),
    challenge      BLOB NOT NULL UNIQUE CHECK (length(challenge) = 32),
    user_id        TEXT,
    credential_id  TEXT,
    created_at_ms  INTEGER NOT NULL,
    expires_at_ms  INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    consumed_at_ms INTEGER,
    CHECK ((purpose = 'step_up') = (user_id IS NOT NULL AND credential_id IS NOT NULL))
) STRICT;
"""


class Purpose(StrEnum):
    LOGIN = "login"
    STEP_UP = "step_up"


@dataclass(frozen=True)
class Session:
    user_id: str
    credential_id: str
    expires_at: datetime


@dataclass(frozen=True)
class CeremonyChallenge:
    id: str
    challenge: bytes
    user_id: str | None
    credential_id: str | None


def _hash(token: str) -> str:
    return hashlib.sha256(b"orbitloom.session.v1\x00" + token.encode()).hexdigest()


class SessionStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime]) -> None:
        self._path = str(path)
        self._clock = clock

    def init(self) -> None:
        with db.connect(self._path) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    def _now_ms(self) -> int:
        return db.to_ms(self._clock())

    # -- sessions -----------------------------------------------------------------

    def create(self, *, user_id: str, credential_id: str, ttl: timedelta) -> str:
        token = secrets.token_urlsafe(32)
        now = self._now_ms()
        with db.transaction(self._path) as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, credential_id, created_at_ms, "
                "expires_at_ms) VALUES (?, ?, ?, ?, ?)",
                (_hash(token), user_id, credential_id, now, now + ttl // timedelta(milliseconds=1)),
            )
        return token

    def lookup(self, token: str | None) -> Session | None:
        """A live session: unexpired, not logged out, and its passkey not revoked."""
        if not token:
            return None
        with db.connect(self._path) as conn:
            row = conn.execute(
                """
                SELECT s.user_id, s.credential_id, s.expires_at_ms
                FROM sessions s JOIN credentials c ON c.id = s.credential_id
                WHERE s.token_hash = ? AND s.revoked_at_ms IS NULL AND s.expires_at_ms > ?
                  AND c.revoked_at_ms IS NULL AND c.user_id = s.user_id
                """,
                (_hash(token), self._now_ms()),
            ).fetchone()
        if row is None:
            return None
        return Session(user_id=row[0], credential_id=row[1], expires_at=db.from_ms(row[2]))

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        with db.transaction(self._path) as conn:
            conn.execute(
                "UPDATE sessions SET revoked_at_ms = ? "
                "WHERE token_hash = ? AND revoked_at_ms IS NULL",
                (self._now_ms(), _hash(token)),
            )

    # -- ceremony challenges --------------------------------------------------------

    def new_challenge(
        self,
        purpose: Purpose,
        *,
        user_id: str | None = None,
        credential_id: str | None = None,
        ttl: timedelta = CHALLENGE_TTL,
    ) -> CeremonyChallenge:
        challenge = CeremonyChallenge(
            id=secrets.token_urlsafe(16),
            challenge=secrets.token_bytes(32),
            user_id=user_id,
            credential_id=credential_id,
        )
        now = self._now_ms()
        with db.transaction(self._path) as conn:
            conn.execute(
                "INSERT INTO ceremony_challenges (id, purpose, challenge, user_id, credential_id, "
                "created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    challenge.id,
                    purpose.value,
                    challenge.challenge,
                    user_id,
                    credential_id,
                    now,
                    now + ttl // timedelta(milliseconds=1),
                ),
            )
        return challenge

    def consume_challenge(self, challenge_id: str, purpose: Purpose) -> CeremonyChallenge | None:
        """Use up a challenge of this purpose. None if unknown, used, expired or other purpose."""
        now = self._now_ms()
        with db.transaction(self._path) as conn:
            row = conn.execute(
                "UPDATE ceremony_challenges SET consumed_at_ms = ? "
                "WHERE id = ? AND purpose = ? AND consumed_at_ms IS NULL AND expires_at_ms > ? "
                "RETURNING id, challenge, user_id, credential_id",
                (now, challenge_id, purpose.value, now),
            ).fetchone()
        if row is None:
            return None
        return CeremonyChallenge(id=row[0], challenge=row[1], user_id=row[2], credential_id=row[3])
