"""FastAPI application factory.

Run (the factory reads ORBITLOOM_RP_ID and ORBITLOOM_DB):
    uv run uvicorn orbitloom_api.main:create_app --factory --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import FastAPI, Response

import lifeguard
from lifeguard.approvals.credentials import CredentialStore
from lifeguard.approvals.proposals import ProposalStore
from lifeguard.approvals.store import ApprovalStore
from lifeguard.approvals.webauthn import WebAuthnVerifier
from lifeguard.policies import Policy
from lifeguard.registry import Registry
from orbitloom_api import errors, routes_approvals, routes_auth
from orbitloom_api.actions import default_policy, default_registry
from orbitloom_api.ratelimit import RateLimiter
from orbitloom_api.security import SecurityMiddleware
from orbitloom_api.services import Services
from orbitloom_api.sessions import SessionStore
from orbitloom_api.settings import Settings
from orbitloom_api.webapp import WebBuild

# FastAPI ships native OpenTelemetry. Turn every part off and exclude every request,
# so nothing is instrumented or exported regardless of environment variables.
TELEMETRY_OFF = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
    "exclude": lambda scope: True,
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


def create_app(
    settings: Settings | None = None,
    *,
    clock: Callable[[], datetime] = _utcnow,
    registry: Registry | None = None,
    policy: Policy | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    registry = registry or default_registry()
    policy = policy or default_policy()
    app = FastAPI(
        title="Orbitloom API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        telemetry=TELEMETRY_OFF,
    )
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    credentials = CredentialStore(settings.db_path, clock=clock)
    credentials.init()
    sessions = SessionStore(settings.db_path, clock=clock)
    sessions.init()
    proposals = ProposalStore(settings.db_path, clock=clock)
    proposals.init()
    approvals = ApprovalStore(settings.db_path, policy=policy, clock=clock)
    approvals.init()
    app.state.services = Services(
        settings=settings,
        clock=clock,
        credentials=credentials,
        verifier=WebAuthnVerifier(settings.relying_party, credentials),
        sessions=sessions,
        registry=registry,
        policy=policy,
        proposals=proposals,
        approvals=approvals,
        enroll_limiter=RateLimiter(
            limit=settings.enroll_rate[0], window=settings.enroll_rate[1], clock=clock
        ),
        login_limiter=RateLimiter(
            limit=settings.login_rate[0], window=settings.login_rate[1], clock=clock
        ),
    )
    errors.install(app)
    app.include_router(routes_auth.router)
    app.include_router(routes_approvals.router)
    app.add_middleware(
        SecurityMiddleware, origin=settings.origin, max_body_bytes=settings.max_body_bytes
    )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "lifeguard": lifeguard.__version__}

    # Must stay last: the catch-all route only sees paths no API route claimed.
    if settings.web_dir is not None:
        _mount_web_build(app, WebBuild.load(settings.web_dir))
    return app


def _mount_web_build(app: FastAPI, build: WebBuild) -> None:
    """Catch-all GET/HEAD route, registered last so API routes always win."""

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def web(path: str) -> Response:
        asset = build.lookup("/" + path)
        if asset is None:
            raise errors.ApiError(404, "not_found")
        headers = {"cache-control": asset.cache_control}
        if asset.csp is not None:
            headers["content-security-policy"] = asset.csp
        return Response(asset.body, media_type=asset.content_type, headers=headers)
