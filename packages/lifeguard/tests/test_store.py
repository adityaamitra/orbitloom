"""Protocol stages 3 (Challenge) and 6 (Claim).

Release gates (blueprint 07): reject modified arguments, expired or replayed approvals
and concurrent claims. CLAUDE.md rule 5: challenge bound to fingerprint, user, device
and expiry; user verification required; consumed atomically, exactly once.
"""

import secrets
import sqlite3
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from lifeguard.approvals.binding import Binding
from lifeguard.approvals.store import (
    MAX_TTL,
    ApprovalStore,
    ClaimRejected,
    ClaimRejection,
    ExecutionState,
    IssueRejected,
    IssueRejection,
)
from lifeguard.approvals.verification import VerifiedAssertion
from lifeguard.policies import Policy

DIGEST = "sha256:" + "cd" * 32
POLICY = Policy(version="2026-12-03.1", approvable_actions=frozenset({"repo.run_tests"}))
USER, CRED = "user-1", "cred-1"


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now += timedelta(**kw)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def db(tmp_path):
    return tmp_path / "lifeguard.sqlite3"


@pytest.fixture
def store(db, clock) -> ApprovalStore:
    s = ApprovalStore(db, policy=POLICY, clock=clock)
    s.init()
    return s


@pytest.fixture
def binding() -> Binding:
    return Binding(
        action_id="repo.run_tests",
        arguments={"repository": "demo", "timeout_seconds": 60},
        target="mac.local",
        policy_version=POLICY.version,
        snapshot_digest=DIGEST,
    )


def assertion(challenge: bytes, *, user=USER, credential=CRED, verified=True) -> VerifiedAssertion:
    """Stands in for a real WebAuthn verifier (stage 5), which comes after the passkey spike."""
    return VerifiedAssertion(
        challenge=challenge, user_id=user, credential_id=credential, user_verified=verified
    )


def issue(store, binding, **kw):
    kw.setdefault("user_id", USER)
    kw.setdefault("device_id", CRED)
    return store.issue_challenge(binding, **kw)


def rejected(reason: ClaimRejection):
    return pytest.raises(ClaimRejected, match=reason.value)


def execution_count(db) -> int:
    with sqlite3.connect(db) as conn:
        return conn.execute("SELECT count(*) FROM executions").fetchone()[0]


# --- negative: claim ---------------------------------------------------------


def test_unknown_approval_is_rejected(store, binding):
    with rejected(ClaimRejection.NOT_FOUND):
        store.claim("does-not-exist", binding=binding, assertion=assertion(b"\0" * 32))


def test_replayed_claim_is_rejected(store, binding, db):
    ch = issue(store, binding)
    store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    with rejected(ClaimRejection.ALREADY_CONSUMED):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    assert execution_count(db) == 1


@pytest.mark.parametrize("past", [timedelta(minutes=5), timedelta(minutes=5, milliseconds=1)])
def test_expired_approval_is_rejected(store, binding, clock, db, past):
    ch = issue(store, binding, ttl=timedelta(minutes=5))
    clock.advance(seconds=past.total_seconds())
    with rejected(ClaimRejection.EXPIRED):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    assert execution_count(db) == 0


@pytest.mark.parametrize(
    "change",
    [
        {"arguments": {"repository": "demo", "timeout_seconds": 6000}},
        {"arguments": {"repository": "other", "timeout_seconds": 60}},
        {"target": "someone-else.local"},
        {"snapshot_digest": "sha256:" + "ef" * 32},
        {"snapshot_digest": None},
    ],
)
def test_modified_inputs_are_rejected(store, binding, db, change):
    ch = issue(store, binding)
    tampered = replace(binding, **change)
    with rejected(ClaimRejection.FINGERPRINT_MISMATCH):
        store.claim(ch.approval_id, binding=tampered, assertion=assertion(ch.challenge))
    assert execution_count(db) == 0


def test_wrong_challenge_is_rejected(store, binding):
    ch = issue(store, binding)
    with rejected(ClaimRejection.CHALLENGE_MISMATCH):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(secrets.token_bytes(32)))


def test_challenge_from_another_approval_is_rejected(store, binding):
    first, second = issue(store, binding), issue(store, binding)
    with rejected(ClaimRejection.CHALLENGE_MISMATCH):
        store.claim(first.approval_id, binding=binding, assertion=assertion(second.challenge))


def test_other_user_is_rejected(store, binding):
    ch = issue(store, binding)
    with rejected(ClaimRejection.USER_MISMATCH):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge, user="u2"))


def test_other_device_credential_is_rejected(store, binding):
    ch = issue(store, binding)
    with rejected(ClaimRejection.DEVICE_MISMATCH):
        store.claim(
            ch.approval_id, binding=binding, assertion=assertion(ch.challenge, credential="c2")
        )


def test_assertion_without_user_verification_is_rejected(store, binding):
    ch = issue(store, binding)
    with rejected(ClaimRejection.USER_NOT_VERIFIED):
        store.claim(
            ch.approval_id, binding=binding, assertion=assertion(ch.challenge, verified=False)
        )


def test_policy_version_change_invalidates_outstanding_approvals(store, binding, db, clock):
    ch = issue(store, binding)
    newer = ApprovalStore(db, policy=replace(POLICY, version="2026-12-04.1"), clock=clock)
    with rejected(ClaimRejection.POLICY_CHANGED):
        newer.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))


def test_policy_is_rechecked_at_claim(store, binding, db, clock):
    ch = issue(store, binding)
    revoked = ApprovalStore(db, policy=replace(POLICY, approvable_actions=frozenset()), clock=clock)
    with rejected(ClaimRejection.POLICY_DENIED):
        revoked.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))


def test_emergency_stop_blocks_claims(store, binding, db):
    ch = issue(store, binding)
    store.set_emergency_stop(True)
    with rejected(ClaimRejection.EMERGENCY_STOP):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    assert execution_count(db) == 0


def test_denied_approval_cannot_be_claimed(store, binding):
    ch = issue(store, binding)
    store.deny(ch.approval_id)
    with rejected(ClaimRejection.DENIED):
        store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))


def test_cannot_deny_a_consumed_approval(store, binding):
    ch = issue(store, binding)
    store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    with pytest.raises(LookupError):
        store.deny(ch.approval_id)


def test_rejected_claims_do_not_change_state(store, binding):
    ch = issue(store, binding)
    tampered = replace(binding, target="evil.local")
    with rejected(ClaimRejection.FINGERPRINT_MISMATCH):
        store.claim(ch.approval_id, binding=tampered, assertion=assertion(ch.challenge))
    store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))


def test_concurrent_claims_have_exactly_one_winner(db, clock, binding):
    setup = ApprovalStore(db, policy=POLICY, clock=clock)
    setup.init()
    ch = issue(setup, binding)
    n = 16
    barrier = threading.Barrier(n)
    results: list[object] = []
    lock = threading.Lock()

    def worker() -> None:
        own = ApprovalStore(db, policy=POLICY, clock=clock)  # separate connections
        barrier.wait()
        try:
            out: object = own.claim(
                ch.approval_id, binding=binding, assertion=assertion(ch.challenge)
            )
        except ClaimRejected as exc:
            out = exc.reason
        with lock:
            results.append(out)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    winners = [r for r in results if not isinstance(r, ClaimRejection)]
    assert len(winners) == 1
    assert results.count(ClaimRejection.ALREADY_CONSUMED) == n - 1
    assert execution_count(db) == 1


def test_schema_enforces_one_execution_per_approval(store, binding, db):
    ch = issue(store, binding)
    execution = store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    with sqlite3.connect(db) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO executions (id, approval_id, state, created_at_ms) VALUES (?, ?, ?, ?)",
            ("another", execution.approval_id, "authorized", 0),
        )


# --- negative: issue ---------------------------------------------------------


def test_issue_refused_during_emergency_stop(store, binding):
    store.set_emergency_stop(True)
    with pytest.raises(IssueRejected, match=IssueRejection.EMERGENCY_STOP.value):
        issue(store, binding)


def test_issue_refused_for_unlisted_action(store, binding):
    with pytest.raises(IssueRejected, match=IssueRejection.POLICY_DENIED.value):
        issue(store, replace(binding, action_id="mac.ping"))


def test_issue_refused_for_stale_policy_version(store, binding):
    with pytest.raises(IssueRejected, match=IssueRejection.POLICY_VERSION_MISMATCH.value):
        issue(store, replace(binding, policy_version="2025-01-01.1"))


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1), MAX_TTL + timedelta(1)])
def test_issue_refused_for_out_of_range_ttl(store, binding, ttl):
    with pytest.raises(ValueError, match="ttl"):
        issue(store, binding, ttl=ttl)


@pytest.mark.parametrize("who", [{"user_id": ""}, {"device_id": ""}])
def test_issue_requires_user_and_device(store, binding, who):
    with pytest.raises(ValueError):
        issue(store, binding, **who)


def test_naive_clock_is_rejected(db, binding):
    s = ApprovalStore(db, policy=POLICY, clock=lambda: datetime(2026, 12, 3, 12, 0))  # noqa: DTZ001
    s.init()
    with pytest.raises(ValueError, match="timezone"):
        issue(s, binding)


# --- positive ----------------------------------------------------------------


def test_challenges_are_random_32_bytes_and_unique(store, binding):
    challenges = {issue(store, binding).challenge for _ in range(50)}
    assert len(challenges) == 50
    assert all(len(c) == 32 for c in challenges)


def test_successful_claim_returns_the_approved_payload(store, binding, clock):
    ch = issue(store, binding)
    assert ch.expires_at == clock.now + timedelta(minutes=5)
    clock.advance(minutes=4, seconds=59)
    execution = store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))
    assert execution.approval_id == ch.approval_id
    assert execution.state is ExecutionState.AUTHORIZED
    assert execution.canonical_payload == binding.canonical_bytes()


def test_emergency_stop_can_be_cleared(store, binding):
    store.set_emergency_stop(True)
    assert store.emergency_stop_active()
    store.set_emergency_stop(False)
    ch = issue(store, binding)
    store.claim(ch.approval_id, binding=binding, assertion=assertion(ch.challenge))


def test_init_is_idempotent(store):
    store.init()
    store.init()
