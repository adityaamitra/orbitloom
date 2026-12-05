"""Protocol stages 3 (Challenge) and 6 (Claim), backed by SQLite.

- issue_challenge: rechecks policy, then stores a random 32-byte challenge bound to
  the fingerprint, user, device credential and expiry.
- claim: in one BEGIN IMMEDIATE transaction, checks every binding and consumes the
  approval with a conditional UPDATE, then creates the execution record. A UNIQUE
  constraint on executions.approval_id backs up the exactly-once guarantee.

Rejected claims never change state. Each call opens its own connection, so one
store instance (or several, in separate threads) can be used concurrently.
"""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path

from lifeguard.approvals import _db
from lifeguard.approvals.binding import Binding
from lifeguard.approvals.verification import VerifiedAssertion
from lifeguard.policies import Decision, Policy

__all__ = [
    "DEFAULT_TTL",
    "MAX_TTL",
    "ApprovalStore",
    "Challenge",
    "ClaimRejected",
    "ClaimRejection",
    "Execution",
    "ExecutionState",
    "IssueRejected",
    "ApprovalOwner",
    "ExecutionView",
    "IssueRejection",
    "PendingApproval",
]

DEFAULT_TTL = timedelta(minutes=5)
MAX_TTL = timedelta(minutes=15)
CHALLENGE_BYTES = 32

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id                TEXT PRIMARY KEY,
    fingerprint       TEXT NOT NULL CHECK (length(fingerprint) = 64),
    canonical_payload BLOB NOT NULL,
    action_id         TEXT NOT NULL,
    policy_version    TEXT NOT NULL,
    user_id           TEXT NOT NULL,
    device_id         TEXT NOT NULL,
    challenge         BLOB NOT NULL UNIQUE CHECK (length(challenge) = 32),
    created_at_ms     INTEGER NOT NULL,
    expires_at_ms     INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    status            TEXT NOT NULL CHECK (status IN ('pending', 'consumed', 'denied')),
    decided_at_ms     INTEGER,
    proposal_id       TEXT,
    CHECK ((status = 'pending') = (decided_at_ms IS NULL))
) STRICT;

-- A proposal executes at most once, whatever the application logic does.
CREATE UNIQUE INDEX IF NOT EXISTS one_consumed_approval_per_proposal
    ON approvals (proposal_id) WHERE status = 'consumed' AND proposal_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS executions (
    id            TEXT PRIMARY KEY,
    approval_id   TEXT NOT NULL UNIQUE REFERENCES approvals (id),
    state         TEXT NOT NULL CHECK (
        state IN ('authorized', 'running', 'succeeded', 'failed', 'outcome_unknown')
    ),
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS emergency_stop (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    active        INTEGER NOT NULL CHECK (active IN (0, 1)),
    changed_at_ms INTEGER NOT NULL
) STRICT;

INSERT OR IGNORE INTO emergency_stop (id, active, changed_at_ms) VALUES (1, 0, 0);
"""


class ClaimRejection(StrEnum):
    NOT_FOUND = "not_found"
    DENIED = "denied"
    ALREADY_CONSUMED = "already_consumed"
    EMERGENCY_STOP = "emergency_stop"
    EXPIRED = "expired"
    CHALLENGE_MISMATCH = "challenge_mismatch"
    USER_NOT_VERIFIED = "user_not_verified"
    USER_MISMATCH = "user_mismatch"
    DEVICE_MISMATCH = "device_mismatch"
    FINGERPRINT_MISMATCH = "fingerprint_mismatch"
    POLICY_CHANGED = "policy_changed"
    POLICY_DENIED = "policy_denied"
    PROPOSAL_ALREADY_APPROVED = "proposal_already_approved"


class IssueRejection(StrEnum):
    EMERGENCY_STOP = "emergency_stop"
    POLICY_VERSION_MISMATCH = "policy_version_mismatch"
    POLICY_DENIED = "policy_denied"
    PROPOSAL_MISMATCH = "proposal_mismatch"
    ALREADY_APPROVED = "already_approved"


class ClaimRejected(Exception):
    def __init__(self, reason: ClaimRejection) -> None:
        super().__init__(reason.value)
        self.reason = reason


class IssueRejected(Exception):
    def __init__(self, reason: IssueRejection) -> None:
        super().__init__(reason.value)
        self.reason = reason


class ExecutionState(StrEnum):
    AUTHORIZED = "authorized"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    OUTCOME_UNKNOWN = "outcome_unknown"


@dataclass(frozen=True)
class Challenge:
    approval_id: str
    challenge: bytes
    expires_at: datetime


@dataclass(frozen=True)
class Execution:
    id: str
    approval_id: str
    state: ExecutionState
    canonical_payload: bytes  # what was approved; executors use this, not caller input


@dataclass(frozen=True)
class PendingApproval:
    """What a verifier needs to check an assertion. Not an authorization."""

    approval_id: str
    challenge: bytes
    user_id: str
    device_id: str
    expires_at: datetime
    proposal_id: str | None = None


@dataclass(frozen=True)
class ApprovalOwner:
    user_id: str
    proposal_id: str | None


@dataclass(frozen=True)
class ExecutionView:
    id: str
    approval_id: str
    proposal_id: str | None
    user_id: str
    action_id: str
    state: str
    created_at: datetime


_utcnow = _db.utcnow
_to_ms = _db.to_ms


class ApprovalStore:
    def __init__(
        self,
        path: str | Path,
        *,
        policy: Policy,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._path = str(path)
        self._policy = policy
        self._clock = clock

    # -- connection handling -------------------------------------------------

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with _db.connect(self._path) as conn:
            yield conn

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with _db.transaction(self._path) as conn:
            yield conn

    def _now_ms(self) -> int:
        return _to_ms(self._clock())

    @staticmethod
    def _stop_active(conn: sqlite3.Connection) -> bool:
        row = conn.execute("SELECT active FROM emergency_stop WHERE id = 1").fetchone()
        return row is None or row[0] != 0  # missing row fails closed

    # -- public API ----------------------------------------------------------

    def init(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    def set_emergency_stop(self, active: bool) -> None:
        with self._transaction() as conn:
            conn.execute(
                "UPDATE emergency_stop SET active = ?, changed_at_ms = ? WHERE id = 1",
                (1 if active else 0, self._now_ms()),
            )

    def emergency_stop_active(self) -> bool:
        with self._connect() as conn:
            return self._stop_active(conn)

    def issue_challenge(
        self,
        binding: Binding,
        *,
        user_id: str,
        device_id: str,
        ttl: timedelta = DEFAULT_TTL,
        proposal_id: str | None = None,
    ) -> Challenge:
        """Issue a challenge. With proposal_id, the binding must match that stored proposal;
        any older pending approval for it is superseded (denied), and a proposal that was
        already approved cannot be challenged again."""
        if not (timedelta(0) < ttl <= MAX_TTL):
            raise ValueError(f"ttl must be in (0, {MAX_TTL}]")
        if not user_id or not device_id:
            raise ValueError("user_id and device_id are required")
        if binding.policy_version != self._policy.version:
            raise IssueRejected(IssueRejection.POLICY_VERSION_MISMATCH)

        approval_id = secrets.token_urlsafe(16)
        challenge = secrets.token_bytes(CHALLENGE_BYTES)
        now = self._clock()
        now_ms = _to_ms(now)
        expires_ms = now_ms + ttl // timedelta(milliseconds=1)

        with self._transaction() as conn:
            stop = self._stop_active(conn)
            if stop:
                raise IssueRejected(IssueRejection.EMERGENCY_STOP)
            if self._policy.decide(binding.action_id, emergency_stop=stop) is Decision.DENY:
                raise IssueRejected(IssueRejection.POLICY_DENIED)
            if proposal_id is not None:
                self._supersede_for_proposal(conn, proposal_id, binding, user_id, now_ms)
            conn.execute(
                """
                INSERT INTO approvals (id, fingerprint, canonical_payload, action_id,
                    policy_version, user_id, device_id, challenge, created_at_ms,
                    expires_at_ms, status, proposal_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    approval_id,
                    binding.fingerprint(),
                    binding.canonical_bytes(),
                    binding.action_id,
                    binding.policy_version,
                    user_id,
                    device_id,
                    challenge,
                    now_ms,
                    expires_ms,
                    proposal_id,
                ),
            )
        return Challenge(approval_id=approval_id, challenge=challenge, expires_at=now + ttl)

    @staticmethod
    def _supersede_for_proposal(
        conn: sqlite3.Connection, proposal_id: str, binding: Binding, user_id: str, now_ms: int
    ) -> None:
        row = conn.execute(
            "SELECT fingerprint, user_id FROM proposals WHERE id = ?", (proposal_id,)
        ).fetchone()
        if (
            row is None
            or row[1] != user_id
            or not hmac.compare_digest(row[0], binding.fingerprint())
        ):
            raise IssueRejected(IssueRejection.PROPOSAL_MISMATCH)
        consumed = conn.execute(
            "SELECT 1 FROM approvals WHERE proposal_id = ? AND status = 'consumed'",
            (proposal_id,),
        ).fetchone()
        if consumed is not None:
            raise IssueRejected(IssueRejection.ALREADY_APPROVED)
        conn.execute(
            "UPDATE approvals SET status = 'denied', decided_at_ms = ? "
            "WHERE proposal_id = ? AND status = 'pending'",
            (now_ms, proposal_id),
        )

    def owner(self, approval_id: str) -> ApprovalOwner | None:
        """Who an approval belongs to, whatever its state. Check this before revealing
        anything about an approval to a caller."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, proposal_id FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return None if row is None else ApprovalOwner(user_id=row[0], proposal_id=row[1])

    def execution(self, execution_id: str) -> ExecutionView | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT e.id, e.approval_id, a.proposal_id, a.user_id, a.action_id, e.state,
                       e.created_at_ms
                FROM executions e JOIN approvals a ON a.id = e.approval_id
                WHERE e.id = ?
                """,
                (execution_id,),
            ).fetchone()
        if row is None:
            return None
        eid, approval_id, proposal_id, user_id, action_id, state, created = row
        return ExecutionView(
            id=eid,
            approval_id=approval_id,
            proposal_id=proposal_id,
            user_id=user_id,
            action_id=action_id,
            state=state,
            created_at=_db.from_ms(created),
        )

    def pending(self, approval_id: str) -> PendingApproval:
        """Look up a claimable approval so its challenge can be verified.

        Fails fast on approvals that cannot be claimed. claim() re-checks all of this
        and more inside its own transaction, so a stale answer here grants nothing.
        """
        with self._connect() as conn:
            row = conn.execute(
                "SELECT challenge, user_id, device_id, expires_at_ms, status, proposal_id "
                "FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            raise ClaimRejected(ClaimRejection.NOT_FOUND)
        challenge, user_id, device_id, expires_at_ms, status, proposal_id = row
        if status == "denied":
            raise ClaimRejected(ClaimRejection.DENIED)
        if status != "pending":
            raise ClaimRejected(ClaimRejection.ALREADY_CONSUMED)
        if self._now_ms() >= expires_at_ms:
            raise ClaimRejected(ClaimRejection.EXPIRED)
        return PendingApproval(
            approval_id=approval_id,
            challenge=challenge,
            user_id=user_id,
            device_id=device_id,
            expires_at=_db.from_ms(expires_at_ms),
            proposal_id=proposal_id,
        )

    def deny(self, approval_id: str) -> None:
        with self._transaction() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status = 'denied', decided_at_ms = ? "
                "WHERE id = ? AND status = 'pending'",
                (self._now_ms(), approval_id),
            )
            if cur.rowcount != 1:
                raise LookupError("no pending approval with that id")

    def claim(
        self,
        approval_id: str,
        *,
        binding: Binding,
        assertion: VerifiedAssertion,
    ) -> Execution:
        presented_fingerprint = binding.fingerprint()
        now_ms = self._now_ms()

        with self._transaction() as conn:
            row = conn.execute(
                """
                SELECT fingerprint, canonical_payload, action_id, policy_version, user_id,
                       device_id, challenge, expires_at_ms, status
                FROM approvals WHERE id = ?
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ClaimRejected(ClaimRejection.NOT_FOUND)
            (fingerprint, payload, action_id, policy_version, user_id, device_id, challenge,
             expires_at_ms, status) = row  # fmt: skip

            if status == "denied":
                raise ClaimRejected(ClaimRejection.DENIED)
            if status != "pending":
                raise ClaimRejected(ClaimRejection.ALREADY_CONSUMED)
            stop = self._stop_active(conn)
            if stop:
                raise ClaimRejected(ClaimRejection.EMERGENCY_STOP)
            if now_ms >= expires_at_ms:
                raise ClaimRejected(ClaimRejection.EXPIRED)
            if not hmac.compare_digest(assertion.challenge, challenge):
                raise ClaimRejected(ClaimRejection.CHALLENGE_MISMATCH)
            if assertion.user_verified is not True:
                raise ClaimRejected(ClaimRejection.USER_NOT_VERIFIED)
            if assertion.user_id != user_id:
                raise ClaimRejected(ClaimRejection.USER_MISMATCH)
            if assertion.credential_id != device_id:
                raise ClaimRejected(ClaimRejection.DEVICE_MISMATCH)
            if not hmac.compare_digest(presented_fingerprint, fingerprint):
                raise ClaimRejected(ClaimRejection.FINGERPRINT_MISMATCH)
            if policy_version != self._policy.version:
                raise ClaimRejected(ClaimRejection.POLICY_CHANGED)
            if self._policy.decide(action_id, emergency_stop=stop) is Decision.DENY:
                raise ClaimRejected(ClaimRejection.POLICY_DENIED)

            try:
                consumed = conn.execute(
                    "UPDATE approvals SET status = 'consumed', decided_at_ms = ? "
                    "WHERE id = ? AND status = 'pending'",
                    (now_ms, approval_id),
                )
            except sqlite3.IntegrityError as exc:  # one_consumed_approval_per_proposal
                raise ClaimRejected(ClaimRejection.PROPOSAL_ALREADY_APPROVED) from exc
            if consumed.rowcount != 1:
                raise ClaimRejected(ClaimRejection.ALREADY_CONSUMED)

            execution_id = secrets.token_urlsafe(16)
            conn.execute(
                "INSERT INTO executions (id, approval_id, state, created_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (execution_id, approval_id, ExecutionState.AUTHORIZED.value, now_ms),
            )

        return Execution(
            id=execution_id,
            approval_id=approval_id,
            state=ExecutionState.AUTHORIZED,
            canonical_payload=payload,
        )
