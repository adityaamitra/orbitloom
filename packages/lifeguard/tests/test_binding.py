"""Protocol stage 2 (Bind): canonicalize action, arguments, target, policy version and
snapshot digest; compute a SHA-256 fingerprint. A hash is not authorization (blueprint 03).
"""

import hashlib
import json
from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lifeguard.approvals.binding import (
    DOMAIN,
    Binding,
    CanonicalizationError,
    bind,
    canonical_json,
)

DIGEST = "sha256:" + "ab" * 32

json_scalars = st.none() | st.booleans() | st.integers() | st.text()
json_values = st.recursive(
    json_scalars,
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(), children, max_size=4)
    ),
    max_leaves=20,
)
json_objects = st.dictionaries(st.text(), json_values, max_size=6)


def make(**overrides) -> Binding:
    fields = {
        "action_id": "repo.run_tests",
        "arguments": {"repository": "demo", "timeout_seconds": 60},
        "target": "mac.local",
        "policy_version": "2026-12-03.1",
        "snapshot_digest": DIGEST,
    }
    fields.update(overrides)
    return Binding(**fields)


# --- negative ----------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        1.5,
        {"nested": [1, 2.0]},
        float("nan"),
        float("inf"),
        b"bytes",
        {1, 2},
        (1, 2),
        {1: "non-string key"},
        object(),
    ],
)
def test_non_canonical_values_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


def test_float_argument_is_rejected_in_binding():
    with pytest.raises(CanonicalizationError):
        make(arguments={"timeout_seconds": 60.0})


@pytest.mark.parametrize(
    "digest",
    [
        "",
        "ab" * 32,
        "sha256:" + "AB" * 32,
        "sha256:" + "ab" * 31,
        "md5:" + "ab" * 16,
        "sha256:../x",
    ],
)
def test_malformed_snapshot_digest_is_rejected(digest):
    with pytest.raises(ValueError, match="snapshot_digest"):
        make(snapshot_digest=digest)


@pytest.mark.parametrize("field", ["action_id", "target", "policy_version"])
def test_empty_required_fields_are_rejected(field):
    with pytest.raises(ValueError):
        make(**{field: ""})


def test_bool_and_int_do_not_collide():
    assert make(arguments={"x": True}).fingerprint() != make(arguments={"x": 1}).fingerprint()


def test_unicode_is_not_normalized_so_lookalikes_fail_closed():
    composed, decomposed = "café", "café"
    a = make(arguments={"repository": composed})
    b = make(arguments={"repository": decomposed})
    assert a.fingerprint() != b.fingerprint()


def test_mutating_source_arguments_after_binding_has_no_effect():
    args = {"repository": "demo", "timeout_seconds": 60}
    binding = make(arguments=args)
    before = binding.fingerprint()
    args["timeout_seconds"] = 999_999
    assert binding.fingerprint() == before
    assert binding.arguments["timeout_seconds"] == 60


def test_fingerprint_is_domain_separated():
    binding = make()
    assert binding.fingerprint() != hashlib.sha256(binding.canonical_bytes()).hexdigest()
    expected = hashlib.sha256(DOMAIN + binding.canonical_bytes()).hexdigest()
    assert binding.fingerprint() == expected


# --- properties --------------------------------------------------------------


@given(json_objects)
def test_canonical_form_ignores_key_order(obj):
    reordered = dict(reversed(list(obj.items())))
    assert canonical_json(obj) == canonical_json(reordered)


@given(json_objects)
def test_canonical_form_round_trips(obj):
    assert json.loads(canonical_json(obj)) == obj


@given(
    field=st.sampled_from(
        ["action_id", "target", "policy_version", "snapshot_digest", "arguments"]
    ),
    data=st.data(),
)
def test_changing_any_bound_field_changes_the_fingerprint(field, data):
    base = make()
    if field == "action_id":
        new = data.draw(
            st.from_regex(r"\A[a-z]{1,8}\.[a-z]{1,8}\Z").filter(lambda v: v != base.action_id)
        )
    elif field == "snapshot_digest":
        new = data.draw(
            st.none() | st.from_regex(r"\Asha256:[0-9a-f]{64}\Z").filter(lambda v: v != DIGEST)
        )
    elif field == "arguments":
        new = data.draw(json_objects.filter(lambda v: v != dict(base.arguments)))
    else:
        new = data.draw(st.text(min_size=1).filter(lambda v: v != getattr(base, field)))
    assert replace(base, **{field: new}).fingerprint() != base.fingerprint()


# --- positive ----------------------------------------------------------------


def test_bind_from_proposed_action(registry):
    action = registry.parse(
        {"action": "repo.run_tests", "arguments": {"timeout_seconds": 60, "repository": "demo"}}
    )
    binding = bind(
        action, target="mac.local", policy_version="2026-12-03.1", snapshot_digest=DIGEST
    )
    assert binding == make()
    assert binding.fingerprint() == make().fingerprint()


def test_snapshot_digest_is_optional():
    assert make(snapshot_digest=None).fingerprint() != make().fingerprint()


def test_known_answer_vector():
    # Guards the canonical format: changing it invalidates every outstanding approval,
    # so it must be a deliberate, versioned change.
    assert make().canonical_bytes() == (
        b'{"action":"repo.run_tests","arguments":{"repository":"demo","timeout_seconds":60},'
        b'"policy_version":"2026-12-03.1","snapshot_digest":"sha256:'
        + b"ab" * 32
        + b'","target":"mac.local","v":1}'
    )
