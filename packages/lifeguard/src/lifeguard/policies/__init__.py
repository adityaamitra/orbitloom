"""Policy evaluation for registered actions.

Authority never derives from content or model output (CLAUDE.md rule 2): a policy
sees only the registered action ID and server-side state such as emergency stop.
Fails closed: actions not listed in ``approvable_actions`` are denied, and no
decision lets an action run without human approval.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["Decision", "Policy"]


class Decision(StrEnum):
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


@dataclass(frozen=True)
class Policy:
    version: str
    approvable_actions: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version:
            raise ValueError("policy version must be a non-empty string")
        if not isinstance(self.approvable_actions, frozenset):
            raise TypeError("approvable_actions must be a frozenset")

    def decide(self, action_id: str, *, emergency_stop: bool) -> Decision:
        if emergency_stop is not False:
            return Decision.DENY
        if action_id not in self.approvable_actions:
            return Decision.DENY
        return Decision.REQUIRE_APPROVAL
