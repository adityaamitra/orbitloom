"""The actions this deployment can propose, and the policy over them.

V0.1 registers one action. Its executor adapter does not exist yet, so approving it
creates an execution record in state 'authorized' and nothing runs.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from lifeguard.policies import Policy
from lifeguard.registry import ActionArgs, ActionSpec, Registry, RiskLevel

POLICY_VERSION = "2026-12-05.1"


class RunTestsArgs(ActionArgs):
    repository: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
    timeout_seconds: Annotated[int, Field(ge=1, le=600)]


RUN_TESTS = ActionSpec(
    id="repo.run_tests",
    args_model=RunTestsArgs,
    risk=RiskLevel.HIGH,
    adapter="container.test_runner",
    description="Run a repository's test suite in a disposable container (no network).",
)


def default_registry() -> Registry:
    registry = Registry()
    registry.register(RUN_TESTS)
    return registry


def default_policy() -> Policy:
    return Policy(version=POLICY_VERSION, approvable_actions=frozenset({RUN_TESTS.id}))
