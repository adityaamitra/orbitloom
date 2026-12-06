"""Server-side proposals (stages 1-2 persisted).

A proposal is a validated, bound action waiting for review. It is stored on the server
so the approval binds to exactly what the user reviewed: the client only ever refers to
a proposal by ID. Rows are integrity-checked on read (fingerprint recomputed), and
ApprovalStore enforces that a proposal is approved at most once.
"""

from __future__ import annotations

import hmac
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path

from lifeguard.approvals import _db
from lifeguard.approvals.binding import Binding
from lifeguard.registry import RiskLevel

__all__ = [
    "MAX_PROPOSAL_TTL",
    "PROPOSAL_TTL",
    "Proposal",
    "ProposalCorrupted",
    "ProposalStore",
    "ProposalUnavailable",
    "ProposalUnavailableReason",
]

PROPOSAL_TTL = timedelta(minutes=30)
MAX_PROPOSAL_TTL = timedelta(hours=2)

SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    fingerprint   TEXT NOT NULL CHECK (length(fingerprint) = 64),
    binding_json  TEXT NOT NULL,
    risk          TEXT NOT NULL CHECK (risk IN ('low', 'high')),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    status        TEXT NOT NULL CHECK (status IN ('open', 'denied')),
    decided_at_ms INTEGER,
    CHECK ((status = 'open') = (decided_at_ms IS NULL))
) STRICT;

CREATE INDEX IF NOT EXISTS proposals_by_user ON proposals (user_id, created_at_ms);
"""


_LIST_OPEN = """
SELECT p.id FROM proposals p
WHERE p.user_id = ? AND p.status = 'open' AND p.expires_at_ms > ?
ORDER BY p.created_at_ms DESC, p.id LIMIT ?
"""
_LIST_OPEN_EXCLUDING_APPROVED = """
SELECT p.id FROM proposals p
WHERE p.user_id = ? AND p.status = 'open' AND p.expires_at_ms > ?
  AND NOT EXISTS (
      SELECT 1 FROM approvals a WHERE a.proposal_id = p.id AND a.status = 'consumed'
  )
ORDER BY p.created_at_ms DESC, p.id LIMIT ?
"""


class ProposalUnavailableReason(StrEnum):
    NOT_FOUND = "not_found"  # also returned for other users' proposals
    EXPIRED = "expired"
    DENIED = "denied"


class ProposalUnavailable(Exception):
    def __init__(self, reason: ProposalUnavailableReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class ProposalCorrupted(Exception):
    """A stored proposal no longer matches its fingerprint. Never act on it."""


@dataclass(frozen=True)
class Proposal:
    id: str
    user_id: str
    binding: Binding
    risk: str
    created_at: datetime
    expires_at: datetime
    status: str


class ProposalStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] = _db.utcnow) -> None:
        self._path = str(path)
        self._clock = clock

    def init(self) -> None:
        with _db.connect(self._path) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    def create(
        self,
        binding: Binding,
        *,
        user_id: str,
        risk: str,
        ttl: timedelta = PROPOSAL_TTL,
    ) -> Proposal:
        if not user_id:
            raise ValueError("user_id is required")
        if risk not in {r.value for r in RiskLevel}:
            raise ValueError("risk must be one of: " + ", ".join(r.value for r in RiskLevel))
        if not (timedelta(0) < ttl <= MAX_PROPOSAL_TTL):
            raise ValueError(f"ttl must be in (0, {MAX_PROPOSAL_TTL}]")
        now = self._clock()
        now_ms = _db.to_ms(now)
        proposal_id = secrets.token_urlsafe(16)
        with _db.transaction(self._path) as conn:
            conn.execute(
                "INSERT INTO proposals (id, user_id, fingerprint, binding_json, risk, "
                "created_at_ms, expires_at_ms, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'open')",
                (
                    proposal_id,
                    user_id,
                    binding.fingerprint(),
                    binding.canonical_bytes().decode("utf-8"),
                    str(risk),
                    now_ms,
                    now_ms + ttl // timedelta(milliseconds=1),
                ),
            )
        return Proposal(
            id=proposal_id,
            user_id=user_id,
            binding=binding,
            risk=str(risk),
            created_at=_db.from_ms(now_ms),
            expires_at=_db.from_ms(now_ms + ttl // timedelta(milliseconds=1)),
            status="open",
        )

    def get(self, proposal_id: str, *, user_id: str) -> Proposal | None:
        """The proposal if it belongs to user_id, else None. Raises ProposalCorrupted."""
        with _db.connect(self._path) as conn:
            row = conn.execute(
                "SELECT id, user_id, fingerprint, binding_json, risk, created_at_ms, "
                "expires_at_ms, status FROM proposals WHERE id = ? AND user_id = ?",
                (proposal_id, user_id),
            ).fetchone()
        if row is None:
            return None
        pid, owner, fingerprint, binding_json, risk, created, expires, status = row
        try:
            data = json.loads(binding_json)
            binding = Binding(
                action_id=data["action"],
                arguments=data["arguments"],
                target=data["target"],
                policy_version=data["policy_version"],
                snapshot_digest=data["snapshot_digest"],
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise ProposalCorrupted(pid) from exc
        if not hmac.compare_digest(binding.fingerprint(), fingerprint):
            raise ProposalCorrupted(pid)
        return Proposal(
            id=pid,
            user_id=owner,
            binding=binding,
            risk=risk,
            created_at=_db.from_ms(created),
            expires_at=_db.from_ms(expires),
            status=status,
        )

    def list_open(self, *, user_id: str, limit: int = 50) -> list[Proposal]:
        """The user's proposals still awaiting a decision, newest first: not denied, not
        expired, and (if approvals are stored in this database) not already approved."""
        if not 1 <= limit <= 200:
            raise ValueError("limit must be in [1, 200]")
        now_ms = _db.to_ms(self._clock())
        with _db.connect(self._path) as conn:
            has_approvals = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'approvals'"
            ).fetchone()
            query = _LIST_OPEN_EXCLUDING_APPROVED if has_approvals else _LIST_OPEN
            ids = [row[0] for row in conn.execute(query, (user_id, now_ms, limit))]
        proposals = [self.get(pid, user_id=user_id) for pid in ids]
        return [p for p in proposals if p is not None]

    def open_for_approval(self, proposal_id: str, *, user_id: str) -> Proposal:
        proposal = self.get(proposal_id, user_id=user_id)
        if proposal is None:
            raise ProposalUnavailable(ProposalUnavailableReason.NOT_FOUND)
        if proposal.status == "denied":
            raise ProposalUnavailable(ProposalUnavailableReason.DENIED)
        if self._clock() >= proposal.expires_at:
            raise ProposalUnavailable(ProposalUnavailableReason.EXPIRED)
        return proposal

    def deny(self, proposal_id: str, *, user_id: str) -> None:
        with _db.transaction(self._path) as conn:
            cur = conn.execute(
                "UPDATE proposals SET status = 'denied', decided_at_ms = ? "
                "WHERE id = ? AND user_id = ? AND status = 'open'",
                (_db.to_ms(self._clock()), proposal_id, user_id),
            )
            if cur.rowcount != 1:
                raise LookupError("no open proposal with that id")
