"""Typed registry of allowed actions.

Protocol stage 1 (Propose): the model returns a registered action ID and typed
arguments. Unknown action IDs and invalid argument schemas are rejected. Proposals
are untrusted input; nothing here grants authority (CLAUDE.md rules 1 and 2).
"""

from __future__ import annotations

import json
import re
import types
import typing
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, ValidationError

__all__ = [
    "ActionArgs",
    "ActionSpec",
    "InvalidArgumentsError",
    "InvalidProposalError",
    "ProposalError",
    "ProposedAction",
    "Registry",
    "RiskLevel",
    "UnknownActionError",
]

_ACTION_ID = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_MAX_ACTION_ID_LEN = 64


class ProposalError(ValueError):
    """Base class for rejected proposals."""


class InvalidProposalError(ProposalError):
    """The proposal envelope is malformed (not the expected JSON object)."""


class UnknownActionError(ProposalError):
    """The proposal names an action that is not registered."""


class InvalidArgumentsError(ProposalError):
    """The arguments do not match the action's schema."""


class RiskLevel(StrEnum):
    LOW = "low"
    HIGH = "high"


class ActionArgs(BaseModel):
    """Base class for action argument models.

    Strict (no type coercion), closed (unknown fields rejected) and immutable.
    Subclasses must not relax this configuration.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    REQUIRED_CONFIG: ClassVar[dict[str, Any]] = {"extra": "forbid", "strict": True, "frozen": True}


def _contains_float(annotation: Any) -> bool:
    if annotation is float:
        return True
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return any(_contains_float(f.annotation) for f in annotation.model_fields.values())
    origin = typing.get_origin(annotation)
    if origin is None and not isinstance(annotation, types.UnionType):
        return False
    return any(_contains_float(arg) for arg in typing.get_args(annotation))


@dataclass(frozen=True)
class ActionSpec:
    id: str
    args_model: type[ActionArgs]
    risk: RiskLevel
    adapter: str
    description: str

    def __post_init__(self) -> None:
        if len(self.id) > _MAX_ACTION_ID_LEN or not _ACTION_ID.fullmatch(self.id):
            raise ValueError(f"invalid action id {self.id!r}: expected e.g. 'repo.run_tests'")
        if not (isinstance(self.args_model, type) and issubclass(self.args_model, ActionArgs)):
            raise TypeError("args_model must be a subclass of lifeguard.registry.ActionArgs")
        config = self.args_model.model_config
        for key, value in ActionArgs.REQUIRED_CONFIG.items():
            if config.get(key) != value:
                raise TypeError(f"args_model config must keep {key}={value!r}")
        if _contains_float(self.args_model):
            raise TypeError("float arguments are not allowed: they have no canonical form")
        if not isinstance(self.risk, RiskLevel):
            raise TypeError("risk must be a RiskLevel")


@dataclass(frozen=True)
class ProposedAction:
    """A schema-valid proposal. Not an approval and not an authorization."""

    spec: ActionSpec
    args: ActionArgs

    @property
    def action_id(self) -> str:
        return self.spec.id


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidProposalError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise InvalidProposalError(f"non-finite number {name} is not allowed")


def _load_json(raw: str | bytes) -> Any:
    try:
        return json.loads(
            raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant
        )
    except InvalidProposalError:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidProposalError("proposal is not valid JSON") from exc


@dataclass
class Registry:
    _specs: dict[str, ActionSpec] = field(default_factory=dict)

    def register(self, spec: ActionSpec) -> None:
        if spec.id in self._specs:
            raise ValueError(f"action {spec.id!r} is already registered")
        self._specs[spec.id] = spec

    def get(self, action_id: str) -> ActionSpec:
        try:
            return self._specs[action_id]
        except KeyError:
            raise UnknownActionError(f"unknown action {action_id!r}") from None

    def parse(self, proposal: Mapping[str, Any] | str | bytes) -> ProposedAction:
        """Validate an untrusted proposal of the form {"action": id, "arguments": {...}}."""
        data = _load_json(proposal) if isinstance(proposal, str | bytes) else proposal
        if not isinstance(data, Mapping):
            raise InvalidProposalError("proposal must be a JSON object")
        if set(data) != {"action", "arguments"}:
            raise InvalidProposalError("proposal must have exactly 'action' and 'arguments'")
        action_id, arguments = data["action"], data["arguments"]
        if not isinstance(action_id, str):
            raise InvalidProposalError("'action' must be a string")
        if not isinstance(arguments, Mapping):
            raise InvalidProposalError("'arguments' must be a JSON object")
        spec = self.get(action_id)
        try:
            args = spec.args_model.model_validate(dict(arguments), strict=True)
        except ValidationError as exc:
            raise InvalidArgumentsError(f"invalid arguments for {action_id!r}") from exc
        return ProposedAction(spec=spec, args=args)
