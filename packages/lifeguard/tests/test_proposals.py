"""Server-side proposals: the binding the user reviews is stored on the server, so the
client never supplies action arguments at approval time. Each proposal executes at
most once."""

import sqlite3
from dataclasses import replace
from datetime import timedelta

import pytest

from lifeguard.approvals.binding import Binding
from lifeguard.approvals.proposals import (
    MAX_PROPOSAL_TTL,
    PROPOSAL_TTL,
    ProposalCorrupted,
    ProposalStore,
    ProposalUnavailable,
    ProposalUnavailableReason,
)
from lifeguard.approvals.store import (
    ApprovalStore,
    ClaimRejected,
    ClaimRejection,
    IssueRejected,
    IssueRejection,
)
from lifeguard.approvals.verification import VerifiedAssertion
from lifeguard.policies import Policy

POLICY = Policy(version="2026-12-05.1", approvable_actions=frozenset({"repo.run_tests"}))
USER, CRED = "user-1", "cred-1"


@pytest.fixture
def binding() -> Binding:
    return Binding(
        action_id="repo.run_tests",
        arguments={"repository": "demo", "timeout_seconds": 60},
        target="mac.local",
        policy_version=POLICY.version,
        snapshot_digest=None,
    )


@pytest.fixture
def proposals(db_path, clock) -> ProposalStore:
    store = ProposalStore(db_path, clock=clock)
    store.init()
    return store


@pytest.fixture
def approvals(db_path, clock) -> ApprovalStore:
    store = ApprovalStore(db_path, policy=POLICY, clock=clock)
    store.init()
    return store


def assertion(challenge: bytes) -> VerifiedAssertion:
    return VerifiedAssertion(
        challenge=challenge, user_id=USER, credential_id=CRED, user_verified=True
    )


def unavailable(reason: ProposalUnavailableReason):
    return pytest.raises(ProposalUnavailable, match=reason.value)


def issue(approvals, binding, proposal_id):
    return approvals.issue_challenge(binding, user_id=USER, device_id=CRED, proposal_id=proposal_id)


# --- negative: proposal store ------------------------------------------------


def test_other_users_cannot_see_a_proposal(proposals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    assert proposals.get(p.id, user_id="user-2") is None
    with unavailable(ProposalUnavailableReason.NOT_FOUND):
        proposals.open_for_approval(p.id, user_id="user-2")


def test_unknown_proposal_is_unavailable(proposals):
    with unavailable(ProposalUnavailableReason.NOT_FOUND):
        proposals.open_for_approval("nope", user_id=USER)


def test_expired_proposal_cannot_be_approved(proposals, binding, clock):
    p = proposals.create(binding, user_id=USER, risk="high")
    clock.advance(seconds=PROPOSAL_TTL.total_seconds())
    with unavailable(ProposalUnavailableReason.EXPIRED):
        proposals.open_for_approval(p.id, user_id=USER)


def test_denied_proposal_cannot_be_approved(proposals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    proposals.deny(p.id, user_id=USER)
    with unavailable(ProposalUnavailableReason.DENIED):
        proposals.open_for_approval(p.id, user_id=USER)


def test_other_user_cannot_deny(proposals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    with pytest.raises(LookupError):
        proposals.deny(p.id, user_id="user-2")
    proposals.open_for_approval(p.id, user_id=USER)


def test_tampered_stored_proposal_is_detected(proposals, binding, db_path):
    p = proposals.create(binding, user_id=USER, risk="high")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE proposals SET binding_json = replace(binding_json, '60', '6000') WHERE id = ?",
            (p.id,),
        )
    with pytest.raises(ProposalCorrupted):
        proposals.get(p.id, user_id=USER)


@pytest.mark.parametrize("ttl_s", [0, -1, MAX_PROPOSAL_TTL.total_seconds() + 1])
def test_proposal_ttl_is_bounded(proposals, binding, ttl_s):
    with pytest.raises(ValueError, match="ttl"):
        proposals.create(binding, user_id=USER, risk="high", ttl=timedelta(seconds=ttl_s))


@pytest.mark.parametrize("risk", ["", "extreme", None])
def test_risk_must_be_known(proposals, binding, risk):
    with pytest.raises(ValueError, match="risk"):
        proposals.create(binding, user_id=USER, risk=risk)


# --- negative: at most one execution per proposal ------------------------------


def test_new_challenge_supersedes_the_pending_one(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    first = issue(approvals, binding, p.id)
    second = issue(approvals, binding, p.id)
    with pytest.raises(ClaimRejected, match=ClaimRejection.DENIED.value):
        approvals.claim(first.approval_id, binding=binding, assertion=assertion(first.challenge))
    approvals.claim(second.approval_id, binding=binding, assertion=assertion(second.challenge))


def test_approved_proposal_cannot_be_challenged_again(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    ch = issue(approvals, binding, p.id)
    approvals.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    with pytest.raises(IssueRejected, match=IssueRejection.ALREADY_APPROVED.value):
        issue(approvals, binding, p.id)


def test_schema_allows_only_one_consumed_approval_per_proposal(
    proposals, approvals, binding, db_path
):
    p = proposals.create(binding, user_id=USER, risk="high")
    a = issue(approvals, binding, p.id)
    approvals.claim(a.approval_id, binding=binding, assertion=assertion(a.challenge))
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO approvals SELECT 'copy', fingerprint, canonical_payload, action_id, "
            "policy_version, user_id, device_id, randomblob(32), created_at_ms, expires_at_ms, "
            "'pending', NULL, proposal_id FROM approvals WHERE id = ?",
            (a.approval_id,),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE approvals SET status = 'consumed', decided_at_ms = 1 WHERE id = 'copy'"
            )


def test_proposal_id_must_match_the_binding(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    other = replace(binding, target="elsewhere.local")
    with pytest.raises(IssueRejected, match=IssueRejection.PROPOSAL_MISMATCH.value):
        issue(approvals, other, p.id)


# --- positive ----------------------------------------------------------------


def test_round_trip_preserves_the_binding(proposals, binding, clock):
    p = proposals.create(binding, user_id=USER, risk="high")
    got = proposals.get(p.id, user_id=USER)
    assert got == p
    assert got.binding == binding
    assert got.binding.fingerprint() == binding.fingerprint()
    assert got.expires_at == clock.now + PROPOSAL_TTL
    assert proposals.open_for_approval(p.id, user_id=USER) == p


def test_pending_reports_the_proposal(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    ch = issue(approvals, binding, p.id)
    assert approvals.pending(ch.approval_id).proposal_id == p.id


def test_execution_lookup_reports_owner_and_action(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    ch = issue(approvals, binding, p.id)
    execution = approvals.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    view = approvals.execution(execution.id)
    assert view.user_id == USER
    assert view.action_id == "repo.run_tests"
    assert view.proposal_id == p.id
    assert view.state == "authorized"
    assert approvals.execution("nope") is None


def test_cannot_challenge_another_users_proposal(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    with pytest.raises(IssueRejected, match=IssueRejection.PROPOSAL_MISMATCH.value):
        approvals.issue_challenge(binding, user_id="user-2", device_id=CRED, proposal_id=p.id)


def test_owner_lookup_ignores_status(proposals, approvals, binding):
    p = proposals.create(binding, user_id=USER, risk="high")
    ch = issue(approvals, binding, p.id)
    approvals.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    owner = approvals.owner(ch.approval_id)
    assert (owner.user_id, owner.proposal_id) == (USER, p.id)
    assert approvals.owner("nope") is None


def test_list_open_is_scoped_and_skips_expired_and_denied(proposals, binding, clock):
    old = proposals.create(binding, user_id=USER, risk="high")
    clock.advance(minutes=29)
    fresh = proposals.create(binding, user_id=USER, risk="high")
    denied = proposals.create(binding, user_id=USER, risk="high")
    proposals.deny(denied.id, user_id=USER)
    proposals.create(binding, user_id="user-2", risk="high")
    clock.advance(minutes=2)  # `old` is now expired
    assert [p.id for p in proposals.list_open(user_id=USER)] == [fresh.id]
    assert old.id not in [p.id for p in proposals.list_open(user_id=USER)]


def test_list_open_is_bounded(proposals, binding):
    for _ in range(5):
        proposals.create(binding, user_id=USER, risk="high")
    assert len(proposals.list_open(user_id=USER, limit=3)) == 3
