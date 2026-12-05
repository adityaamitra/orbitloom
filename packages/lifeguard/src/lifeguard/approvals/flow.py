"""Stages 5 and 6 together: verify the passkey assertion, then claim atomically."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from lifeguard.approvals.binding import Binding
from lifeguard.approvals.store import ApprovalStore, Execution
from lifeguard.approvals.verification import AssertionVerifier

__all__ = ["authorize"]


def authorize(
    store: ApprovalStore,
    verifier: AssertionVerifier,
    approval_id: str,
    *,
    binding: Binding,
    credential: Mapping[str, Any] | str | bytes,
) -> Execution:
    """Verify `credential` against the approval's challenge and user, then claim it.

    Raises ClaimRejected or VerificationFailed. The claim re-checks challenge, user,
    credential, fingerprint, expiry, policy and emergency stop in one transaction.
    """
    pending = store.pending(approval_id)
    assertion = verifier.verify(
        credential, expected_challenge=pending.challenge, user_id=pending.user_id
    )
    return store.claim(approval_id, binding=binding, assertion=assertion)
