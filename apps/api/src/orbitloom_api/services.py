"""Everything a request handler needs, built once per app."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from fastapi import Request

from lifeguard.approvals.credentials import CredentialStore
from lifeguard.approvals.proposals import ProposalStore
from lifeguard.approvals.store import ApprovalStore
from lifeguard.approvals.webauthn import WebAuthnVerifier
from lifeguard.policies import Policy
from lifeguard.registry import Registry
from orbitloom_api.errors import ApiError
from orbitloom_api.ratelimit import RateLimiter
from orbitloom_api.sessions import Session, SessionStore
from orbitloom_api.settings import Settings

SESSION_COOKIE = "__Host-orbitloom-session"


@dataclass
class Services:
    settings: Settings
    clock: Callable[[], datetime]
    credentials: CredentialStore
    verifier: WebAuthnVerifier
    sessions: SessionStore
    registry: Registry
    policy: Policy
    proposals: ProposalStore
    approvals: ApprovalStore
    enroll_limiter: RateLimiter
    login_limiter: RateLimiter


def services(request: Request) -> Services:
    return request.app.state.services


def current_session(request: Request) -> Session:
    session = services(request).sessions.lookup(request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise ApiError(401, "not_signed_in")
    return session
