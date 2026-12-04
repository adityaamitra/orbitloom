"""Protocol stage 2 (Bind): canonical form and SHA-256 fingerprint.

The fingerprint binds exactly what the user approves: action, arguments, target,
policy version and snapshot digest. It is an input to authorization, never
authorization itself (blueprint 03, "A hash is not authorization").

Canonical form v1 (Orbitloom-specific, not RFC 8785):
- JSON values only: null, bool, int, str, list, object with str keys. No floats.
- Object keys sorted by code point, separators "," and ":", no whitespace.
- UTF-8, non-ASCII emitted as-is. Strings are NOT Unicode-normalized, so
  look-alike strings produce different fingerprints (fails closed).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from lifeguard.registry import ProposedAction

__all__ = ["DOMAIN", "Binding", "CanonicalizationError", "bind", "canonical_json"]

CANONICAL_VERSION = 1
DOMAIN = b"orbitloom.lifeguard.binding.v1\x00"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class CanonicalizationError(ValueError):
    """The value cannot be represented in the canonical form."""


def _check(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise CanonicalizationError(f"{path}: {type(value).__name__} is not allowed")


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def canonical_json(value: Any) -> bytes:
    _check(value)
    text = json.dumps(
        _plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("strings must be valid Unicode") from exc


@dataclass(frozen=True)
class Binding:
    action_id: str
    arguments: Mapping[str, Any]
    target: str
    policy_version: str
    snapshot_digest: str | None = None
    _canonical: bytes = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        for name in ("action_id", "target", "policy_version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if self.snapshot_digest is not None and not (
            isinstance(self.snapshot_digest, str) and _DIGEST.fullmatch(self.snapshot_digest)
        ):
            raise ValueError("snapshot_digest must look like 'sha256:<64 lowercase hex>'")
        if not isinstance(self.arguments, Mapping):
            raise CanonicalizationError("arguments must be an object")
        canonical = canonical_json(
            {
                "v": CANONICAL_VERSION,
                "action": self.action_id,
                "arguments": self.arguments,
                "target": self.target,
                "policy_version": self.policy_version,
                "snapshot_digest": self.snapshot_digest,
            }
        )
        # Freeze a private copy so later mutation of the caller's dict cannot drift
        # away from what was fingerprinted.
        frozen_args = json.loads(canonical)["arguments"]
        object.__setattr__(self, "arguments", MappingProxyType(frozen_args))
        object.__setattr__(self, "_canonical", canonical)

    def canonical_bytes(self) -> bytes:
        return self._canonical

    def fingerprint(self) -> str:
        return hashlib.sha256(DOMAIN + self._canonical).hexdigest()


def bind(
    action: ProposedAction,
    *,
    target: str,
    policy_version: str,
    snapshot_digest: str | None = None,
) -> Binding:
    return Binding(
        action_id=action.action_id,
        arguments=action.args.model_dump(mode="python"),
        target=target,
        policy_version=policy_version,
        snapshot_digest=snapshot_digest,
    )
