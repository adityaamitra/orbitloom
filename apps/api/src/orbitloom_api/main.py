"""FastAPI application factory.

Run (the factory reads ORBITLOOM_RP_ID and ORBITLOOM_DB):
    uv run uvicorn orbitloom_api.main:create_app --factory --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import FastAPI

import lifeguard
from lifeguard.approvals.credentials import CredentialStore
from lifeguard.approvals.webauthn import WebAuthnVerifier
from orbitloom_api import errors, routes_auth
from orbitloom_api.ratelimit import RateLimiter
from orbitloom_api.security import SecurityMiddleware
from orbitloom_api.services import Services
from orbitloom_api.sessions import SessionStore
from orbitloom_api.settings import Settings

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
) -> FastAPI:
    settings = settings or Settings.from_env()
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
    app.state.services = Services(
        settings=settings,
        clock=clock,
        credentials=credentials,
        verifier=WebAuthnVerifier(settings.relying_party, credentials),
        sessions=sessions,
        enroll_limiter=RateLimiter(
            limit=settings.enroll_rate[0], window=settings.enroll_rate[1], clock=clock
        ),
        login_limiter=RateLimiter(
            limit=settings.login_rate[0], window=settings.login_rate[1], clock=clock
        ),
    )
    errors.install(app)
    app.include_router(routes_auth.router)
    app.add_middleware(
        SecurityMiddleware, origin=settings.origin, max_body_bytes=settings.max_body_bytes
    )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "lifeguard": lifeguard.__version__}

    return app
