"""Protocol stage 5 (Verify) seam.

A real verifier checks the WebAuthn assertion: signature, challenge, origin, RP ID,
credential ownership and the user-verification flag. It is implemented after the
passkey spike (docs/decisions/). Claims accept only a VerifiedAssertion, and the
store still compares its challenge, user and credential against the stored
approval, so a verifier bug cannot widen what an approval covers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

__all__ = ["AssertionVerifier", "VerifiedAssertion"]


@dataclass(frozen=True)
class VerifiedAssertion:
    challenge: bytes
    user_id: str
    credential_id: str
    user_verified: bool


class AssertionVerifier(Protocol):
    def verify(self, assertion: bytes, *, expected_challenge: bytes) -> VerifiedAssertion:
        """Verify a WebAuthn assertion or raise. Never returns for an invalid assertion."""
        ...
