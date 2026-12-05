"""Protocol stage 5 (Verify).

An AssertionVerifier checks a WebAuthn assertion: signature, challenge, origin, RP ID,
credential ownership and the user-verification flag (lifeguard.approvals.webauthn
implements it). Claims accept only a VerifiedAssertion, and ApprovalStore.claim still
compares its challenge, user and credential against the stored approval, so a
verifier bug cannot widen what an approval covers.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

__all__ = ["AssertionVerifier", "VerifiedAssertion"]


@dataclass(frozen=True)
class VerifiedAssertion:
    challenge: bytes
    user_id: str
    credential_id: str
    user_verified: bool


class AssertionVerifier(Protocol):
    def verify(
        self,
        credential: Mapping[str, Any] | str | bytes,
        *,
        expected_challenge: bytes,
        user_id: str,
    ) -> VerifiedAssertion:
        """Verify a WebAuthn assertion or raise. Never returns for an invalid assertion."""
        ...
