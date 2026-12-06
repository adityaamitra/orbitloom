"""Proposals, approvals, executions and emergency stop (blueprint 07 contracts).

Every route needs a session, and every resource is scoped to its owner: other users'
proposals, approvals and executions look exactly like missing ones (404). A session
never approves anything by itself; approval needs a fresh passkey assertion on the
approval's own challenge, from the passkey the session signed in with.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from lifeguard.approvals.binding import bind
from lifeguard.approvals.flow import authorize
from lifeguard.approvals.proposals import (
    Proposal,
    ProposalCorrupted,
    ProposalUnavailable,
    ProposalUnavailableReason,
)
from lifeguard.approvals.store import ClaimRejected, ClaimRejection, IssueRejected, IssueRejection
from lifeguard.approvals.webauthn import VerificationFailed
from lifeguard.policies import Decision
from lifeguard.registry import InvalidArgumentsError, InvalidProposalError, UnknownActionError
from orbitloom_api.errors import ApiError
from orbitloom_api.services import Services, current_session, services
from orbitloom_api.sessions import Purpose, Session

router = APIRouter()

Id = Annotated[str, Field(min_length=1, max_length=128)]
Svc = Annotated[Services, Depends(services)]
Sess = Annotated[Session, Depends(current_session)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ProposeBody(Strict):
    proposal: dict[str, Any]


class ChallengeBody(Strict):
    proposal_id: Id


class VerifyBody(Strict):
    approval_id: Id
    credential: dict[str, Any]


class StepUpBody(Strict):
    challenge_id: Id
    credential: dict[str, Any]


class Empty(Strict):
    pass


_UNAVAILABLE = {
    ProposalUnavailableReason.NOT_FOUND: (404, "not_found"),
    ProposalUnavailableReason.EXPIRED: (410, "expired"),
    ProposalUnavailableReason.DENIED: (409, "denied"),
}
_ISSUE_STATUS = {
    IssueRejection.EMERGENCY_STOP: 403,
    IssueRejection.POLICY_DENIED: 403,
    IssueRejection.POLICY_VERSION_MISMATCH: 409,
    IssueRejection.PROPOSAL_MISMATCH: 409,
    IssueRejection.ALREADY_APPROVED: 409,
}


def _review(svc: Services, proposal: Proposal) -> dict[str, Any]:
    b = proposal.binding
    return {
        "proposal_id": proposal.id,
        "action": b.action_id,
        "description": svc.registry.get(b.action_id).description,
        "arguments": dict(b.arguments),
        "target": b.target,
        "risk": proposal.risk,
        "policy_version": b.policy_version,
        "fingerprint": b.fingerprint(),
        "expires_at": proposal.expires_at.isoformat(),
    }


def _open_proposal(svc: Services, proposal_id: str, user_id: str) -> Proposal:
    try:
        return svc.proposals.open_for_approval(proposal_id, user_id=user_id)
    except ProposalUnavailable as exc:
        status, error = _UNAVAILABLE[exc.reason]
        raise ApiError(status, error) from exc
    except ProposalCorrupted as exc:
        raise ApiError(409, "proposal_corrupted") from exc


# --- proposals ------------------------------------------------------------------------


@router.post("/proposals", status_code=201)
def create_proposal(body: ProposeBody, session: Sess, svc: Svc) -> dict:
    try:
        action = svc.registry.parse(body.proposal)
    except UnknownActionError as exc:
        raise ApiError(422, "unknown_action") from exc
    except InvalidArgumentsError as exc:
        raise ApiError(422, "invalid_arguments") from exc
    except InvalidProposalError as exc:
        raise ApiError(422, "invalid_proposal") from exc
    stop = svc.approvals.emergency_stop_active()
    if svc.policy.decide(action.action_id, emergency_stop=stop) is Decision.DENY:
        raise ApiError(403, "emergency_stop" if stop else "policy_denied")
    binding = bind(
        action,
        target=svc.settings.target,
        policy_version=svc.policy.version,
        snapshot_digest=None,
    )
    proposal = svc.proposals.create(binding, user_id=session.user_id, risk=action.spec.risk.value)
    return _review(svc, proposal)


@router.get("/proposals")
def list_proposals(request: Request, session: Sess, svc: Svc) -> dict:
    """The approval inbox. Only `?status=open` is supported."""
    params = request.query_params
    if set(params.keys()) != {"status"} or params.getlist("status") != ["open"]:
        raise ApiError(422, "invalid_request")
    try:
        proposals = svc.proposals.list_open(user_id=session.user_id)
    except ProposalCorrupted as exc:
        raise ApiError(409, "proposal_corrupted") from exc
    return {"proposals": [_review(svc, p) for p in proposals]}


@router.get("/proposals/{proposal_id}")
def get_proposal(proposal_id: str, session: Sess, svc: Svc) -> dict:
    try:
        proposal = svc.proposals.get(proposal_id, user_id=session.user_id)
    except ProposalCorrupted as exc:
        raise ApiError(409, "proposal_corrupted") from exc
    if proposal is None:
        raise ApiError(404, "not_found")
    return _review(svc, proposal)


@router.post("/proposals/{proposal_id}/deny", status_code=204)
def deny_proposal(proposal_id: str, _: Empty, session: Sess, svc: Svc) -> Response:
    try:
        svc.proposals.deny(proposal_id, user_id=session.user_id)
    except LookupError as exc:
        raise ApiError(404, "not_found") from exc
    return Response(status_code=204)


# --- approvals ------------------------------------------------------------------------


@router.post("/approvals/challenge")
def approval_challenge(body: ChallengeBody, session: Sess, svc: Svc) -> dict:
    proposal = _open_proposal(svc, body.proposal_id, session.user_id)
    try:
        issued = svc.approvals.issue_challenge(
            proposal.binding,
            user_id=session.user_id,
            device_id=session.credential_id,  # bound to the passkey this session used
            proposal_id=proposal.id,
        )
    except IssueRejected as exc:
        raise ApiError(_ISSUE_STATUS[exc.reason], exc.reason.value) from exc
    options = svc.verifier.authentication_options(
        issued.challenge, credential_ids=[session.credential_id]
    )
    return {
        "approval_id": issued.approval_id,
        "expires_at": issued.expires_at.isoformat(),
        "publicKey": options,
        "review": _review(svc, proposal),
    }


@router.post("/approvals/verify", status_code=201)
def approval_verify(body: VerifyBody, session: Sess, svc: Svc) -> dict:
    owner = svc.approvals.owner(body.approval_id)
    if owner is None or owner.user_id != session.user_id or owner.proposal_id is None:
        raise ApiError(404, "not_found")
    try:
        proposal = svc.proposals.get(owner.proposal_id, user_id=session.user_id)
    except ProposalCorrupted as exc:
        raise ApiError(409, "proposal_corrupted") from exc
    if proposal is None:
        raise ApiError(404, "not_found")
    try:
        execution = authorize(
            svc.approvals,
            svc.verifier,
            body.approval_id,
            binding=proposal.binding,  # the server's copy; the client never sends arguments
            credential=body.credential,
        )
    except ClaimRejected as exc:
        status = 404 if exc.reason is ClaimRejection.NOT_FOUND else 409
        raise ApiError(status, exc.reason.value) from exc
    except VerificationFailed as exc:
        raise ApiError(403, exc.reason.value) from exc
    return {
        "execution_id": execution.id,
        "approval_id": execution.approval_id,
        "state": execution.state.value,
    }


@router.post("/approvals/{approval_id}/deny", status_code=204)
def deny_approval(approval_id: str, _: Empty, session: Sess, svc: Svc) -> Response:
    owner = svc.approvals.owner(approval_id)
    if owner is None or owner.user_id != session.user_id:
        raise ApiError(404, "not_found")
    try:
        svc.approvals.deny(approval_id)
    except LookupError as exc:
        raise ApiError(409, "not_pending") from exc
    if owner.proposal_id is not None:
        try:
            svc.proposals.deny(owner.proposal_id, user_id=session.user_id)
        except LookupError:
            pass  # already denied
    return Response(status_code=204)


# --- executions -----------------------------------------------------------------------


@router.get("/executions/{execution_id}")
def get_execution(execution_id: str, session: Sess, svc: Svc) -> dict:
    view = svc.approvals.execution(execution_id)
    if view is None or view.user_id != session.user_id:
        raise ApiError(404, "not_found")
    return {
        "execution_id": view.id,
        "approval_id": view.approval_id,
        "proposal_id": view.proposal_id,
        "action": view.action_id,
        "state": view.state,
        "created_at": view.created_at.isoformat(),
    }


# --- emergency stop ---------------------------------------------------------------------


@router.get("/emergency-stop")
def emergency_stop_status(session: Sess, svc: Svc) -> dict:
    return {"active": svc.approvals.emergency_stop_active()}


@router.post("/emergency-stop")
def emergency_stop_on(_: Empty, session: Sess, svc: Svc) -> dict:
    """Turning the stop on is deliberately easy: a session is enough."""
    svc.approvals.set_emergency_stop(True)
    return {"active": True}


@router.post("/emergency-stop/clear/options")
def emergency_stop_clear_options(_: Empty, session: Sess, svc: Svc) -> dict:
    challenge = svc.sessions.new_challenge(
        Purpose.STEP_UP, user_id=session.user_id, credential_id=session.credential_id
    )
    options = svc.verifier.authentication_options(
        challenge.challenge, credential_ids=[session.credential_id]
    )
    return {"challenge_id": challenge.id, "publicKey": options}


@router.post("/emergency-stop/clear")
def emergency_stop_clear(body: StepUpBody, session: Sess, svc: Svc) -> dict:
    """Turning the stop off needs a fresh passkey assertion from the session's passkey."""
    challenge = svc.sessions.consume_challenge(body.challenge_id, Purpose.STEP_UP)
    if (
        challenge is None
        or challenge.user_id != session.user_id
        or challenge.credential_id != session.credential_id
    ):
        raise ApiError(403, "challenge_invalid")
    try:
        assertion = svc.verifier.verify(
            body.credential, expected_challenge=challenge.challenge, user_id=session.user_id
        )
    except VerificationFailed as exc:
        raise ApiError(403, exc.reason.value) from exc
    if assertion.credential_id != session.credential_id:
        raise ApiError(403, "device_mismatch")
    svc.approvals.set_emergency_stop(False)
    return {"active": False}
