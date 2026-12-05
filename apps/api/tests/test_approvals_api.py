"""Proposals, approvals, executions and emergency stop over the API.

Blueprint 03/07: the client refers to a server-stored proposal by ID; every approval
needs a fresh passkey assertion bound to the session's passkey; a session alone never
approves anything; a proposal executes at most once.
"""

import pytest
from fastapi.testclient import TestClient

RUN_TESTS = {"action": "repo.run_tests", "arguments": {"repository": "demo", "timeout_seconds": 60}}


@pytest.fixture
def new_client(app):
    return lambda: TestClient(
        app,
        base_url="https://orbit-mac.example.ts.net",
        headers={"Origin": "https://orbit-mac.example.ts.net", "X-Orbitloom-Request": "1"},
    )


def sign_in(client, authenticator, b64):
    start = client.post("/auth/login/options", json={}).json()
    r = client.post(
        "/auth/login/verify",
        json={
            "challenge_id": start["challenge_id"],
            "credential": authenticator.assertion(b64[1](start["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 200, r.text
    return authenticator


@pytest.fixture
def signed_in(client, enrol, b64):
    return sign_in(client, enrol(), b64)


def propose(client, proposal=None):
    return client.post("/proposals", json={"proposal": proposal or RUN_TESTS})


def challenge(client, proposal_id):
    return client.post("/approvals/challenge", json={"proposal_id": proposal_id})


def approve(client, authenticator, start, b64, **kw):
    ch = b64[1](start["publicKey"]["challenge"])
    return client.post(
        "/approvals/verify",
        json={"approval_id": start["approval_id"], "credential": authenticator.assertion(ch, **kw)},
    )


def error(r):
    return r.json().get("error")


# --- negative: authentication --------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/proposals", {"proposal": RUN_TESTS}),
        ("GET", "/proposals/x", None),
        ("POST", "/proposals/x/deny", {}),
        ("POST", "/approvals/challenge", {"proposal_id": "x"}),
        ("POST", "/approvals/verify", {"approval_id": "x", "credential": {}}),
        ("POST", "/approvals/x/deny", {}),
        ("GET", "/executions/x", None),
        ("GET", "/emergency-stop", None),
        ("POST", "/emergency-stop", {}),
        ("POST", "/emergency-stop/clear/options", {}),
        ("POST", "/emergency-stop/clear", {"challenge_id": "x", "credential": {}}),
    ],
)
def test_everything_requires_a_session(client, method, path, body):
    r = client.request(method, path, json=body)
    assert r.status_code == 401
    assert error(r) == "not_signed_in"


# --- negative: proposals (untrusted input, CLAUDE.md rule 2) -----------------------------


@pytest.mark.parametrize(
    ("proposal", "expected"),
    [
        ({"action": "shell.exec", "arguments": {"cmd": "id"}}, "unknown_action"),
        ({"action": "repo.run_tests", "arguments": {"repository": "demo"}}, "invalid_arguments"),
        (
            {"action": "repo.run_tests", "arguments": {**RUN_TESTS["arguments"], "network": True}},
            "invalid_arguments",
        ),
        (
            {
                "action": "repo.run_tests",
                "arguments": {"repository": "../etc", "timeout_seconds": 60},
            },
            "invalid_arguments",
        ),
        (
            {"action": "repo.run_tests", "arguments": {"repository": "demo", "timeout_seconds": 0}},
            "invalid_arguments",
        ),
        (
            {
                "action": "repo.run_tests",
                "arguments": {"repository": "demo", "timeout_seconds": 6e1},
            },
            "invalid_arguments",
        ),
        (
            {"action": "repo.run_tests", "arguments": RUN_TESTS["arguments"], "x": 1},
            "invalid_proposal",
        ),
    ],
)
def test_invalid_proposals_are_rejected(client, signed_in, proposal, expected):
    r = propose(client, proposal)
    assert r.status_code == 422
    assert error(r) == expected


def test_other_users_cannot_see_or_challenge_a_proposal(client, new_client, signed_in, enrol, b64):
    pid = propose(client).json()["proposal_id"]
    other = new_client()
    sign_in(other, enrol("guest"), b64)
    assert other.get(f"/proposals/{pid}").status_code == 404
    assert challenge(other, pid).status_code == 404
    assert other.post(f"/proposals/{pid}/deny", json={}).status_code == 404


def test_expired_proposal_cannot_be_challenged(client, signed_in, clock):
    pid = propose(client).json()["proposal_id"]
    clock.advance(minutes=31)
    r = challenge(client, pid)
    assert r.status_code == 410
    assert error(r) == "expired"


def test_denied_proposal_cannot_be_challenged(client, signed_in):
    pid = propose(client).json()["proposal_id"]
    assert client.post(f"/proposals/{pid}/deny", json={}).status_code == 204
    r = challenge(client, pid)
    assert r.status_code == 409
    assert error(r) == "denied"


# --- negative: approvals ---------------------------------------------------------------


def test_verify_body_cannot_carry_arguments(client, signed_in, b64):
    pid = propose(client).json()["proposal_id"]
    start = challenge(client, pid).json()
    r = client.post(
        "/approvals/verify",
        json={
            "approval_id": start["approval_id"],
            "credential": signed_in.assertion(b64[1](start["publicKey"]["challenge"])),
            "arguments": {"repository": "evil", "timeout_seconds": 600},
        },
    )
    assert r.status_code == 422
    assert error(r) == "invalid_request"


def test_approval_requires_user_verification(client, signed_in, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    r = approve(client, signed_in, start, b64, uv=False)
    assert r.status_code == 403
    assert error(r) == "invalid_assertion"


def test_approval_is_bound_to_the_session_passkey(client, signed_in, enrol, b64):
    other_passkey = enrol(label="Mac")  # same user, different passkey
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    assert [c["id"] for c in start["publicKey"]["allowCredentials"]] == [signed_in.id]
    r = approve(client, other_passkey, start, b64)
    assert r.status_code == 409
    assert error(r) == "device_mismatch"


def test_other_user_cannot_complete_an_approval(client, new_client, signed_in, enrol, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    other = new_client()
    guest = sign_in(other, enrol("guest"), b64)
    r = approve(other, guest, start, b64)
    assert r.status_code == 404
    assert approve(client, signed_in, start, b64).status_code == 201


def test_replayed_approval_is_rejected(client, signed_in, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    ch = b64[1](start["publicKey"]["challenge"])
    body = {"approval_id": start["approval_id"], "credential": signed_in.assertion(ch)}
    assert client.post("/approvals/verify", json=body).status_code == 201
    r = client.post("/approvals/verify", json=body)
    assert r.status_code == 409
    assert error(r) == "already_consumed"


def test_new_challenge_supersedes_the_old_one(client, signed_in, b64):
    pid = propose(client).json()["proposal_id"]
    first = challenge(client, pid).json()
    second = challenge(client, pid).json()
    r = approve(client, signed_in, first, b64)
    assert r.status_code == 409
    assert error(r) == "denied"
    assert approve(client, signed_in, second, b64).status_code == 201


def test_a_proposal_executes_at_most_once(client, signed_in, b64):
    pid = propose(client).json()["proposal_id"]
    assert approve(client, signed_in, challenge(client, pid).json(), b64).status_code == 201
    r = challenge(client, pid)
    assert r.status_code == 409
    assert error(r) == "already_approved"


def test_denied_approval_cannot_be_completed(client, signed_in, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    assert client.post(f"/approvals/{start['approval_id']}/deny", json={}).status_code == 204
    r = approve(client, signed_in, start, b64)
    assert r.status_code == 409
    assert error(r) == "denied"


def test_expired_approval_cannot_be_completed(client, signed_in, b64, clock):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    clock.advance(minutes=5)
    r = approve(client, signed_in, start, b64)
    assert r.status_code == 409
    assert error(r) == "expired"


def test_other_users_executions_are_hidden(client, new_client, signed_in, enrol, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    execution_id = approve(client, signed_in, start, b64).json()["execution_id"]
    other = new_client()
    sign_in(other, enrol("guest"), b64)
    assert other.get(f"/executions/{execution_id}").status_code == 404


# --- negative: emergency stop -------------------------------------------------------------


def test_emergency_stop_blocks_new_and_pending_approvals(client, signed_in, b64):
    pending = challenge(client, propose(client).json()["proposal_id"]).json()
    assert client.post("/emergency-stop", json={}).json() == {"active": True}
    r = approve(client, signed_in, pending, b64)
    assert r.status_code == 409
    assert error(r) == "emergency_stop"
    r = propose(client)
    assert r.status_code == 403
    assert error(r) == "emergency_stop"


def test_clearing_the_stop_needs_a_fresh_passkey(client, signed_in, b64):
    client.post("/emergency-stop", json={})
    start = client.post("/emergency-stop/clear/options", json={}).json()
    ch = b64[1](start["publicKey"]["challenge"])
    r = client.post(
        "/emergency-stop/clear",
        json={
            "challenge_id": start["challenge_id"],
            "credential": signed_in.assertion(ch, uv=False),
        },
    )
    assert r.status_code == 403
    assert client.get("/emergency-stop").json() == {"active": True}


def test_clearing_the_stop_with_another_passkey_is_rejected(client, signed_in, enrol, b64):
    other_passkey = enrol(label="Mac")
    client.post("/emergency-stop", json={})
    start = client.post("/emergency-stop/clear/options", json={}).json()
    ch = b64[1](start["publicKey"]["challenge"])
    r = client.post(
        "/emergency-stop/clear",
        json={"challenge_id": start["challenge_id"], "credential": other_passkey.assertion(ch)},
    )
    assert r.status_code == 403
    assert client.get("/emergency-stop").json() == {"active": True}


def test_sign_in_and_step_up_challenges_are_not_interchangeable(client, signed_in, b64):
    client.post("/emergency-stop", json={})
    login = client.post("/auth/login/options", json={}).json()
    r = client.post(
        "/emergency-stop/clear",
        json={
            "challenge_id": login["challenge_id"],
            "credential": signed_in.assertion(b64[1](login["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 403
    assert error(r) == "challenge_invalid"
    step_up = client.post("/emergency-stop/clear/options", json={}).json()
    r = client.post(
        "/auth/login/verify",
        json={
            "challenge_id": step_up["challenge_id"],
            "credential": signed_in.assertion(b64[1](step_up["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 403
    assert error(r) == "challenge_invalid"


# --- positive --------------------------------------------------------------------------------


def test_end_to_end_approval(client, signed_in, b64):
    r = propose(client)
    assert r.status_code == 201
    review = r.json()
    assert review["action"] == "repo.run_tests"
    assert review["arguments"] == RUN_TESTS["arguments"]
    assert review["risk"] == "high"
    assert review["target"] == "orbit-mac.example.ts.net"
    assert len(review["fingerprint"]) == 64
    assert client.get(f"/proposals/{review['proposal_id']}").json() == review

    start = challenge(client, review["proposal_id"])
    assert start.status_code == 200
    assert start.json()["publicKey"]["userVerification"] == "required"
    assert start.json()["review"]["fingerprint"] == review["fingerprint"]

    done = approve(client, signed_in, start.json(), b64)
    assert done.status_code == 201
    execution = client.get(f"/executions/{done.json()['execution_id']}")
    assert execution.status_code == 200
    assert execution.json()["state"] == "authorized"
    assert execution.json()["action"] == "repo.run_tests"
    assert execution.json()["proposal_id"] == review["proposal_id"]


def test_stop_then_clear_then_approve(client, signed_in, b64):
    client.post("/emergency-stop", json={})
    start = client.post("/emergency-stop/clear/options", json={}).json()
    r = client.post(
        "/emergency-stop/clear",
        json={
            "challenge_id": start["challenge_id"],
            "credential": signed_in.assertion(b64[1](start["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 200
    assert r.json() == {"active": False}
    pid = propose(client).json()["proposal_id"]
    assert approve(client, signed_in, challenge(client, pid).json(), b64).status_code == 201


def test_other_user_cannot_deny_an_approval(client, new_client, signed_in, enrol, b64):
    start = challenge(client, propose(client).json()["proposal_id"]).json()
    other = new_client()
    sign_in(other, enrol("guest"), b64)
    r = other.post(f"/approvals/{start['approval_id']}/deny", json={})
    assert r.status_code == 404
    assert approve(client, signed_in, start, b64).status_code == 201


def test_other_users_step_up_challenge_is_rejected(client, new_client, signed_in, enrol, b64):
    client.post("/emergency-stop", json={})
    owners_challenge = client.post("/emergency-stop/clear/options", json={}).json()
    other = new_client()
    guest = sign_in(other, enrol("guest"), b64)
    r = other.post(
        "/emergency-stop/clear",
        json={
            "challenge_id": owners_challenge["challenge_id"],
            "credential": guest.assertion(b64[1](owners_challenge["publicKey"]["challenge"])),
        },
    )
    assert r.status_code == 403
    assert error(r) == "challenge_invalid"
    assert client.get("/emergency-stop").json() == {"active": True}


# --- inbox -------------------------------------------------------------------------------


def test_inbox_requires_a_session(client):
    assert client.get("/proposals?status=open").status_code == 401


def test_inbox_lists_only_my_open_proposals(client, new_client, signed_in, enrol, b64):
    mine = propose(client).json()["proposal_id"]
    denied = propose(client).json()["proposal_id"]
    client.post(f"/proposals/{denied}/deny", json={})
    approved = propose(client).json()["proposal_id"]
    approve(client, signed_in, challenge(client, approved).json(), b64)
    other = new_client()
    sign_in(other, enrol("guest"), b64)
    propose(other)
    r = client.get("/proposals?status=open")
    assert r.status_code == 200
    assert [p["proposal_id"] for p in r.json()["proposals"]] == [mine]


@pytest.mark.parametrize("query", ["", "?status=all", "?status=denied", "?status=open&x=1"])
def test_inbox_only_supports_open(client, signed_in, query):
    r = client.get(f"/proposals{query}")
    assert r.status_code == 422
    assert error(r) == "invalid_request"
