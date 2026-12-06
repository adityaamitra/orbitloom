"""ASGI middleware applied to every request before routing (blueprint 04).

- Strict security headers, including the blueprint's CSP, on every response.
- Unsafe methods must come from the exact origin and carry `X-Orbitloom-Request: 1`
  (a CORS-safelisted request cannot set it, so cross-site forms and fetches fail).
- Unsafe methods must send JSON, within a size limit that also bounds streamed bodies.
- Unexpected exceptions become a generic JSON 500 (no stack traces to the client).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

log = logging.getLogger("orbitloom_api.security")

CSP_DIRECTIVES: tuple[tuple[str, str], ...] = (
    ("default-src", "'self'"),
    ("script-src", "'self'"),
    ("style-src", "'self'"),
    ("connect-src", "'self'"),
    ("img-src", "'self'"),
    ("font-src", "'self'"),
    ("manifest-src", "'self'"),
    ("object-src", "'none'"),
    ("frame-src", "'none'"),
    ("base-uri", "'none'"),
    ("frame-ancestors", "'none'"),
    ("form-action", "'self'"),
)


def build_csp(script_hashes: tuple[str, ...] = ()) -> str:
    """The base CSP, optionally allowing specific inline scripts by hash. Never
    'unsafe-inline' or 'unsafe-eval'."""
    parts = []
    for name, value in CSP_DIRECTIVES:
        if name == "script-src" and script_hashes:
            value = " ".join((value, *script_hashes))
        parts.append(f"{name} {value}")
    return "; ".join(parts)


CSP = build_csp()

SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"strict-transport-security", b"max-age=63072000"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    (b"cache-control", b"no-store"),
]
_SECURITY_HEADER_NAMES = {name for name, _ in SECURITY_HEADERS}
# A route may set these itself (the static web route sets a per-page CSP built with
# build_csp, and long caching for hashed assets). Every other header is forced.
_ROUTE_OVERRIDABLE = {b"content-security-policy", b"cache-control"}
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REQUEST_HEADER = "x-orbitloom-request"


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, *, origin: str, max_body_bytes: int) -> None:
        self.app = app
        self.origin = origin
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                kept = []
                route_set = set()
                for k, v in message.get("headers", []):
                    name = k.lower()
                    if name in _ROUTE_OVERRIDABLE:
                        route_set.add(name)
                        kept.append((name, v))
                    elif name not in _SECURITY_HEADER_NAMES and name != b"server":
                        kept.append((k, v))
                forced = [(k, v) for k, v in SECURITY_HEADERS if k not in route_set]
                message["headers"] = kept + forced
            await send(message)

        async def reject(status: int, error: str) -> None:
            body = json.dumps({"error": error}).encode()
            await send_with_headers(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send_with_headers({"type": "http.response.body", "body": body})

        headers: dict[str, list[str]] = {}
        for raw_name, raw_value in scope.get("headers", []):
            headers.setdefault(raw_name.decode("latin-1").lower(), []).append(
                raw_value.decode("latin-1")
            )

        def single(name: str) -> str | None:
            values = headers.get(name, [])
            return values[0] if len(values) == 1 else None  # duplicates count as missing

        if scope["method"] not in SAFE_METHODS:
            if single("origin") != self.origin:
                await reject(403, "bad_origin")
                return
            if single(REQUEST_HEADER) != "1":
                await reject(403, "missing_request_header")
                return
            content_type = (single("content-type") or "").split(";")[0].strip().lower()
            if content_type != "application/json":
                await reject(415, "unsupported_media_type")
                return
            declared = single("content-length")
            if declared is not None:
                if not declared.isdigit():
                    await reject(400, "bad_content_length")
                    return
                if int(declared) > self.max_body_bytes:
                    await reject(413, "body_too_large")
                    return
            # Buffer the body (bounded) so streamed bodies cannot exceed the limit.
            chunks: list[bytes] = []
            size = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                size += len(chunk)
                if size > self.max_body_bytes:
                    await reject(413, "body_too_large")
                    return
                chunks.append(chunk)
                if not message.get("more_body", False):
                    break
            buffered = b"".join(chunks)
            delivered = False

            async def replay() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": buffered, "more_body": False}
                return await receive()

            downstream_receive: Receive = replay
        else:
            downstream_receive = receive

        try:
            await self.app(scope, downstream_receive, send_with_headers)
        except Exception:
            log.exception("unhandled error on %s %s", scope["method"], scope.get("path"))
            if not started:
                await reject(500, "internal_error")
                return
            raise
