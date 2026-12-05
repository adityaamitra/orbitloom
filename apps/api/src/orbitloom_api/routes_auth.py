"""Passkey enrolment, sign-in and sessions."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from lifeguard.approvals.credentials import EnrollmentRejected
from lifeguard.approvals.webauthn import VerificationFailed
from orbitloom_api.errors import ApiError
from orbitloom_api.services import SESSION_COOKIE, Services, current_session, services
from orbitloom_api.sessions import Purpose, Session

router = APIRouter(prefix="/auth")

UserId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
Id = Annotated[str, Field(min_length=1, max_length=128)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EnrollOptions(Strict):
    user_id: UserId
    code: Annotated[str, Field(min_length=1, max_length=32)]


class EnrollVerify(Strict):
    challenge_id: Id
    credential: dict[str, Any]
    label: Annotated[str, Field(min_length=1, max_length=64)]


class Empty(Strict):
    pass


class LoginVerify(Strict):
    challenge_id: Id
    credential: dict[str, Any]


def _limit(allowed: bool) -> None:
    if not allowed:
        raise ApiError(429, "rate_limited")


@router.post("/enroll/options")
def enroll_options(body: EnrollOptions, svc: Annotated[Services, Depends(services)]) -> dict:
    _limit(svc.enroll_limiter.allow())
    try:
        start = svc.verifier.begin_registration(body.user_id, body.code, user_name=body.user_id)
    except EnrollmentRejected as exc:
        raise ApiError(403, exc.reason.value) from exc
    return {"challenge_id": start.challenge_id, "publicKey": start.options}


@router.post("/enroll/verify", status_code=201)
def enroll_verify(body: EnrollVerify, svc: Annotated[Services, Depends(services)]) -> dict:
    _limit(svc.enroll_limiter.allow())
    try:
        record = svc.verifier.finish_registration(
            body.challenge_id, body.credential, label=body.label
        )
    except EnrollmentRejected as exc:
        raise ApiError(403, exc.reason.value) from exc
    except ValueError as exc:
        raise ApiError(422, "invalid_request") from exc
    return {"credential_id": record.id, "label": record.label}


@router.post("/login/options")
def login_options(_: Empty, svc: Annotated[Services, Depends(services)]) -> dict:
    _limit(svc.login_limiter.allow())
    challenge = svc.sessions.new_challenge(Purpose.LOGIN)
    # No allowCredentials: the passkey sheet offers the user's discoverable passkeys.
    options = svc.verifier.authentication_options(challenge.challenge, credential_ids=[])
    return {"challenge_id": challenge.id, "publicKey": options}


@router.post("/login/verify")
def login_verify(
    body: LoginVerify, response: Response, svc: Annotated[Services, Depends(services)]
) -> dict:
    _limit(svc.login_limiter.allow())
    challenge = svc.sessions.consume_challenge(body.challenge_id, Purpose.LOGIN)
    if challenge is None:
        raise ApiError(403, "challenge_invalid")
    raw_id = body.credential.get("rawId")
    if not isinstance(raw_id, str):
        raise ApiError(403, "malformed")
    record = svc.credentials.get(raw_id)
    if record is None:
        raise ApiError(403, "unknown_credential")
    try:
        assertion = svc.verifier.verify(
            body.credential, expected_challenge=challenge.challenge, user_id=record.user_id
        )
    except VerificationFailed as exc:
        raise ApiError(403, exc.reason.value) from exc
    ttl = svc.settings.session_ttl
    token = svc.sessions.create(
        user_id=assertion.user_id, credential_id=assertion.credential_id, ttl=ttl
    )
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(ttl.total_seconds()),
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return {"user_id": assertion.user_id, "credential_id": assertion.credential_id}


@router.post("/logout", status_code=204)
def logout(_: Empty, request: Request, svc: Annotated[Services, Depends(services)]) -> Response:
    svc.sessions.revoke(request.cookies.get(SESSION_COOKIE))
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.get("/session")
def session_info(session: Annotated[Session, Depends(current_session)]) -> dict:
    return {
        "user_id": session.user_id,
        "credential_id": session.credential_id,
        "expires_at": session.expires_at.isoformat(),
    }
