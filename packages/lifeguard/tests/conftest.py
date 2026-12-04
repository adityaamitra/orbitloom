"""Shared fixtures. Fake data only (CLAUDE.md)."""

import pytest

from lifeguard.registry import ActionArgs, ActionSpec, Registry, RiskLevel


class RunTestsArgs(ActionArgs):
    repository: str
    timeout_seconds: int


class NoArgs(ActionArgs):
    pass


RUN_TESTS = ActionSpec(
    id="repo.run_tests",
    args_model=RunTestsArgs,
    risk=RiskLevel.HIGH,
    adapter="container.test_runner",
    description="Run a repository's test suite in a disposable container.",
)

PING = ActionSpec(
    id="mac.ping",
    args_model=NoArgs,
    risk=RiskLevel.LOW,
    adapter="fake.ping",
    description="No-op used in tests.",
)


@pytest.fixture
def run_tests_spec() -> ActionSpec:
    return RUN_TESTS


@pytest.fixture
def ping_spec() -> ActionSpec:
    return PING


@pytest.fixture
def registry() -> Registry:
    reg = Registry()
    reg.register(RUN_TESTS)
    reg.register(PING)
    return reg
