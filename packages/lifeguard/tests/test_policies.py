"""Policy: every action needs human approval; anything not explicitly listed is denied."""

import pytest

from lifeguard.policies import Decision, Policy


def make(**kw) -> Policy:
    return Policy(version="2026-12-03.1", approvable_actions=frozenset({"repo.run_tests"}), **kw)


def test_there_is_no_auto_allow_decision():
    assert set(Decision) == {Decision.REQUIRE_APPROVAL, Decision.DENY}


def test_unlisted_action_is_denied():
    assert make().decide("mac.ping", emergency_stop=False) is Decision.DENY


def test_emergency_stop_denies_everything():
    assert make().decide("repo.run_tests", emergency_stop=True) is Decision.DENY


def test_emergency_stop_must_be_stated_explicitly():
    with pytest.raises(TypeError):
        make().decide("repo.run_tests")  # type: ignore[call-arg]


@pytest.mark.parametrize("version", ["", None, 1])
def test_version_must_be_a_non_empty_string(version):
    with pytest.raises(ValueError):
        Policy(version=version, approvable_actions=frozenset())  # type: ignore[arg-type]


def test_approvable_actions_must_be_immutable():
    with pytest.raises(TypeError):
        Policy(version="v1", approvable_actions={"repo.run_tests"})  # type: ignore[arg-type]


def test_listed_action_requires_approval():
    assert make().decide("repo.run_tests", emergency_stop=False) is Decision.REQUIRE_APPROVAL
