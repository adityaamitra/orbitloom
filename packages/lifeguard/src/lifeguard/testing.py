"""Test support: a software WebAuthn platform authenticator.

Not for production use. Requires the optional extra: `lifeguard[testing]`
(cbor2, cryptography). Shaped like an iCloud Keychain passkey (decision 0001).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT = 0x01, 0x04, 0x08, 0x10, 0x40


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftAuthenticator:
    """A software platform authenticator shaped like an iCloud Keychain passkey:
    ES256, 'none' attestation, backup-eligible and backed up, counter 0."""

    def __init__(self, rp_id: str) -> None:
        self.rp_id = rp_id
        self.origin = f"https://{rp_id}"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(20)
        self.sign_count = 0
        self.user_handle: bytes | None = None

    @property
    def id(self) -> str:
        return b64u(self.credential_id)

    def _cose_key(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
        )

    @staticmethod
    def _client_data(kind, challenge, origin, cross_origin, extra) -> bytes:
        data = {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": cross_origin}
        data.update(extra or {})
        return json.dumps(data).encode()

    def register(
        self,
        options: dict,
        *,
        uv: bool = True,
        origin: str | None = None,
        rp_id: str | None = None,
        cross_origin: bool = False,
        kind: str = "webauthn.create",
        challenge: str | None = None,
        client_extra: dict | None = None,
    ) -> dict:
        origin, rp_id = origin or self.origin, rp_id or self.rp_id
        self.user_handle = unb64u(options["user"]["id"])
        cdj = self._client_data(
            kind, challenge or options["challenge"], origin, cross_origin, client_extra
        )
        flags = FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT | (FLAG_UV if uv else 0)
        auth = hashlib.sha256(rp_id.encode()).digest() + bytes([flags])
        auth += struct.pack(">I", self.sign_count) + b"\0" * 16
        auth += struct.pack(">H", len(self.credential_id)) + self.credential_id + self._cose_key()
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(cdj),
                "attestationObject": b64u(att),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }

    def assertion(
        self,
        challenge: bytes,
        *,
        uv: bool = True,
        up: bool = True,
        origin: str | None = None,
        rp_id: str | None = None,
        cross_origin: bool = False,
        kind: str = "webauthn.get",
        sign_count: int | None = None,
        user_handle: bytes | None | str = "default",
        client_extra: dict | None = None,
    ) -> dict:
        origin, rp_id = origin or self.origin, rp_id or self.rp_id
        cdj = self._client_data(kind, b64u(challenge), origin, cross_origin, client_extra)
        flags = FLAG_BE | FLAG_BS | (FLAG_UP if up else 0) | (FLAG_UV if uv else 0)
        count = self.sign_count if sign_count is None else sign_count
        auth = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", count)
        sig = self.key.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        response = {
            "clientDataJSON": b64u(cdj),
            "authenticatorData": b64u(auth),
            "signature": b64u(sig),
        }
        handle = self.user_handle if user_handle == "default" else user_handle
        if handle is not None:
            response["userHandle"] = b64u(handle)
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }
