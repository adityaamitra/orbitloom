# /// script
# requires-python = ">=3.14"
# dependencies = [
#     "fastapi==0.165.1",
#     "uvicorn==0.55.0",
#     "webauthn==3.0.1",
# ]
# ///
"""Passkey spike: does WebAuthn with user verification work in an installed iPhone
Home Screen web app? (blueprint 07, open questions).

Throwaway code. Not imported by apps/ or packages/. In-memory state, one fake user.
Binds to 127.0.0.1 only; `tailscale serve` provides HTTPS on the tailnet.

Run:  SPIKE_RP_ID=<machine>.<tailnet>.ts.net uv run spikes/passkey/server.py
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
RESULTS = HERE / "results.jsonl"  # gitignored; no keys or secrets are written
CHALLENGE_TTL_S = 120

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; manifest-src 'self'; object-src 'none'; frame-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


@dataclass
class StoredCredential:
    public_key: bytes
    sign_count: int
    device_type: str
    backed_up: bool


@dataclass
class State:
    rp_id: str
    origin: str
    user_handle: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    credentials: dict[str, StoredCredential] = field(default_factory=dict)
    # one outstanding challenge per ceremony; single use, short expiry
    challenges: dict[str, tuple[bytes, float]] = field(default_factory=dict)

    def new_challenge(self, ceremony: str) -> bytes:
        challenge = secrets.token_bytes(32)
        self.challenges[ceremony] = (challenge, time.monotonic() + CHALLENGE_TTL_S)
        return challenge

    def take_challenge(self, ceremony: str) -> bytes:
        entry = self.challenges.pop(ceremony, None)
        if entry is None or time.monotonic() > entry[1]:
            raise HTTPException(400, "no valid challenge; start again")
        return entry[0]


def _val(x: Any) -> Any:
    """webauthn 3.0.1 types some fields as enums but can return plain strings (e.g. fmt)."""
    return getattr(x, "value", x)


def record(request: Request, ceremony: str, body: dict[str, Any], result: dict[str, Any]) -> None:
    line = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "ceremony": ceremony,
        "standalone": body.get("standalone"),
        "user_agent": request.headers.get("user-agent"),
        **result,
    }
    with RESULTS.open("a") as fh:
        fh.write(json.dumps(line) + "\n")
    print(json.dumps(line), flush=True)


def create_app(state: State) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(Exception)
    async def json_errors(request: Request, exc: Exception) -> JSONResponse:
        # Always answer in JSON so the page can show the real error.
        return JSONResponse(
            {"ok": False, "error": f"server error: {type(exc).__name__}: {exc}"}, status_code=500
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/app.js")
    def script() -> FileResponse:
        return FileResponse(STATIC / "app.js", media_type="text/javascript")

    @app.get("/style.css")
    def style() -> FileResponse:
        return FileResponse(STATIC / "style.css", media_type="text/css")

    @app.get("/manifest.webmanifest")
    def manifest() -> FileResponse:
        return FileResponse(STATIC / "manifest.webmanifest", media_type="application/manifest+json")

    @app.post("/register/options")
    def register_options() -> Response:
        options = generate_registration_options(
            rp_id=state.rp_id,
            rp_name="Orbitloom passkey spike",
            user_id=state.user_handle,
            user_name="spike-user",
            user_display_name="Spike User (fake)",
            challenge=state.new_challenge("register"),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(cid))
                for cid in state.credentials
            ],
        )
        return Response(options_to_json(options), media_type="application/json")

    @app.post("/register/verify")
    async def register_verify(request: Request) -> JSONResponse:
        body = await request.json()
        try:
            verified = verify_registration_response(
                credential=body["credential"],
                expected_challenge=state.take_challenge("register"),
                expected_rp_id=state.rp_id,
                expected_origin=state.origin,
                require_user_verification=True,
            )
        except HTTPException:
            raise
        except Exception as exc:  # spike: report any verification failure to the page
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            record(request, "register", body, result)
            return JSONResponse(result, status_code=400)
        cid = bytes_to_base64url(verified.credential_id)
        result = {
            "ok": True,
            "credential_id": cid[:12] + "…",
            "user_verified": verified.user_verified,
            "device_type": str(_val(verified.credential_device_type)),
            "backed_up": verified.credential_backed_up,
            "fmt": str(_val(verified.fmt)),
            "aaguid": verified.aaguid,
        }
        record(request, "register", body, result)  # log before storing, so nothing is hidden
        state.credentials[cid] = StoredCredential(
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            device_type=result["device_type"],
            backed_up=verified.credential_backed_up,
        )
        return JSONResponse(result)

    @app.post("/login/options")
    def login_options() -> Response:
        options = generate_authentication_options(
            rp_id=state.rp_id,
            challenge=state.new_challenge("login"),
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return Response(options_to_json(options), media_type="application/json")

    @app.post("/login/verify")
    async def login_verify(request: Request) -> JSONResponse:
        body = await request.json()
        challenge = state.take_challenge("login")
        cid = body.get("credential", {}).get("rawId", "")
        stored = state.credentials.get(cid)
        if stored is None:
            result = {"ok": False, "error": "unknown credential (server restarted? register again)"}
            record(request, "login", body, result)
            return JSONResponse(result, status_code=400)
        try:
            verified = verify_authentication_response(
                credential=body["credential"],
                expected_challenge=challenge,
                expected_rp_id=state.rp_id,
                expected_origin=state.origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except Exception as exc:  # spike: report any verification failure to the page
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            record(request, "login", body, result)
            return JSONResponse(result, status_code=400)
        stored.sign_count = verified.new_sign_count
        result = {
            "ok": True,
            "credential_id": cid[:12] + "…",
            "user_verified": verified.user_verified,
            "device_type": str(_val(verified.credential_device_type)),
            "backed_up": verified.credential_backed_up,
            "sign_count": verified.new_sign_count,
        }
        record(request, "login", body, result)
        return JSONResponse(result)

    return app


def tailscale_name() -> str | None:
    """This machine's MagicDNS name, or None if the tailscale CLI is unavailable."""
    import shutil
    import subprocess

    exe = shutil.which("tailscale")
    if exe is None:
        return None
    try:
        out = subprocess.run(  # noqa: S603 (fixed argv, no shell, no user input)
            [exe, "status", "--json"], capture_output=True, text=True, timeout=5, check=True
        ).stdout
        return json.loads(out)["Self"]["DNSName"].rstrip(".")
    except subprocess.SubprocessError, OSError, ValueError, KeyError:
        return None


def main() -> None:
    rp_id = os.environ.get("SPIKE_RP_ID", "").strip().rstrip(".")
    if not rp_id or "/" in rp_id or ":" in rp_id:
        sys.exit("Set SPIKE_RP_ID to your tailnet host name, e.g. orbit-mac.tailXXXX.ts.net")
    current = tailscale_name()
    if current is None:
        print("warning: could not read the Tailscale name; not checking SPIKE_RP_ID", flush=True)
    elif current != rp_id:
        sys.exit(
            f"SPIKE_RP_ID={rp_id} but this Mac's Tailscale name is {current}. "
            "They must match or Safari rejects the passkey."
        )
    state = State(rp_id=rp_id, origin=f"https://{rp_id}")
    print(f"RP ID {rp_id}; open {state.origin} on the iPhone. Results -> {RESULTS}", flush=True)
    uvicorn.run(create_app(state), host="127.0.0.1", port=8000, proxy_headers=False)


if __name__ == "__main__":
    main()
