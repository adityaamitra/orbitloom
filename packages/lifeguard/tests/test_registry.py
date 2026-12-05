"""Protocol stage 1 (Propose): reject unknown actions and invalid schemas.

Proposals are untrusted model output (CLAUDE.md rule 2).
"""

import json

import pytest
from pydantic import ConfigDict, ValidationError

from lifeguard.registry import (
    ActionArgs,
    ActionSpec,
    InvalidArgumentsError,
    InvalidProposalError,
    RiskLevel,
    UnknownActionError,
)


class NoArgs(ActionArgs):
    pass


def _spec(action_id: str, model: type) -> ActionSpec:
    return ActionSpec(
        id=action_id, args_model=model, risk=RiskLevel.LOW, adapter="f", description=""
    )


VALID = {"action": "repo.run_tests", "arguments": {"repository": "demo", "timeout_seconds": 60}}


# --- negative: proposals -----------------------------------------------------


def test_unknown_action_is_rejected(registry):
    with pytest.raises(UnknownActionError):
        registry.parse({"action": "shell.exec", "arguments": {"cmd": "rm -rf /"}})


def test_action_id_must_be_a_string(registry):
    with pytest.raises(InvalidProposalError):
        registry.parse({"action": ["repo.run_tests"], "arguments": {}})


@pytest.mark.parametrize(
    "proposal",
    [
        {"arguments": {}},  # missing action
        {"action": "mac.ping"},  # missing arguments
        {"action": "mac.ping", "arguments": {}, "approved": True},  # extra top-level key
        {"action": "mac.ping", "arguments": []},  # arguments not an object
        ["mac.ping", {}],  # not an object at all
    ],
)
def test_malformed_proposal_is_rejected(registry, proposal):
    with pytest.raises(InvalidProposalError):
        registry.parse(proposal)


def test_extra_argument_is_rejected(registry):
    args = {"repository": "demo", "timeout_seconds": 60, "network": "enabled"}
    with pytest.raises(InvalidArgumentsError):
        registry.parse({"action": "repo.run_tests", "arguments": args})


def test_missing_argument_is_rejected(registry):
    with pytest.raises(InvalidArgumentsError):
        registry.parse({"action": "repo.run_tests", "arguments": {"repository": "demo"}})


@pytest.mark.parametrize("bad_timeout", ["60", 60.0, True, None])
def test_wrong_argument_type_is_rejected_without_coercion(registry, bad_timeout):
    args = {"repository": "demo", "timeout_seconds": bad_timeout}
    with pytest.raises(InvalidArgumentsError):
        registry.parse({"action": "repo.run_tests", "arguments": args})


def test_json_with_duplicate_keys_is_rejected(registry):
    raw = '{"action": "mac.ping", "action": "repo.run_tests", "arguments": {}}'
    with pytest.raises(InvalidProposalError):
        registry.parse(raw)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_json_non_finite_numbers_are_rejected(registry, constant):
    raw = (
        '{"action": "repo.run_tests", "arguments": '
        f'{{"repository": "demo", "timeout_seconds": {constant}}}}}'
    )
    with pytest.raises(InvalidProposalError):
        registry.parse(raw)


def test_invalid_json_is_rejected(registry):
    with pytest.raises(InvalidProposalError):
        registry.parse('{"action": "mac.ping", ')


# --- negative: registration --------------------------------------------------


def test_duplicate_registration_is_rejected(registry, run_tests_spec):
    with pytest.raises(ValueError, match="already registered"):
        registry.register(run_tests_spec)


@pytest.mark.parametrize("bad_id", ["", "Shell", "x", "has space", "a" * 65, "../etc"])
def test_invalid_action_id_is_rejected(bad_id):
    with pytest.raises(ValueError):
        _spec(bad_id, NoArgs)


def test_args_model_must_derive_from_action_args():
    from pydantic import BaseModel

    class Loose(BaseModel):
        x: int

    with pytest.raises(TypeError):
        _spec("mac.loose", Loose)


def test_args_model_cannot_relax_strict_config():
    class Relaxed(ActionArgs):
        model_config = ConfigDict(extra="allow", strict=False)
        x: int

    with pytest.raises(TypeError, match="config"):
        _spec("mac.relaxed", Relaxed)


@pytest.mark.parametrize("annotation", [float, float | None, list[float], dict[str, float]])
def test_float_fields_are_rejected_at_registration(annotation):
    model = type("FloatArgs", (ActionArgs,), {"__annotations__": {"ratio": annotation}})
    with pytest.raises(TypeError, match="float"):
        _spec("mac.floaty", model)


# --- positive ----------------------------------------------------------------


def test_valid_proposal_from_dict(registry, run_tests_spec):
    action = registry.parse(VALID)
    assert action.spec is run_tests_spec
    assert action.action_id == "repo.run_tests"
    assert isinstance(action.args, run_tests_spec.args_model)
    assert action.args.timeout_seconds == 60


def test_valid_proposal_from_json_text_and_bytes(registry):
    raw = json.dumps(VALID)
    assert registry.parse(raw).args == registry.parse(raw.encode()).args


def test_parsed_arguments_are_immutable(registry):
    action = registry.parse(VALID)
    with pytest.raises(ValidationError):
        action.args.timeout_seconds = 0


def test_no_argument_action(registry, ping_spec):
    assert registry.parse({"action": "mac.ping", "arguments": {}}).spec is ping_spec


def test_get_returns_registered_spec(registry, run_tests_spec):
    assert registry.get("repo.run_tests") is run_tests_spec
    with pytest.raises(UnknownActionError):
        registry.get("nope.nope")
