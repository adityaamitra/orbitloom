"""WebAuthn registration and assertion verification (protocol stage 5).

Built on py_webauthn, with the checks decision 0001 called for:
- user verification required on every ceremony;
- origin is exactly https://<rp_id>; cross-origin ceremonies are rejected (the library
  parses `crossOrigin` but does not enforce it);
- a signature counter of 0 is normal for synced passkeys and accepted; a counter that
  goes backwards from a nonzero value is rejected;
- library result fields typed as enums may be plain strings, so read them defensively.

Every failure raises; nothing returns a partially verified result.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from lifeguard.approvals.credentials import (
    CredentialRecord,
    CredentialStore,
    EnrollmentRejected,
    EnrollmentRejection,
)
from lifeguard.approvals.verification import VerifiedAssertion

__all__ = [
    "RegistrationStart",
    "RelyingParty",
    "VerificationFailed",
    "VerificationFailure",
    "WebAuthnVerifier",
]

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_LABEL_MAX = 64
_LIBRARY_ERRORS = (WebAuthnException, ValueError, TypeError, KeyError)


class VerificationFailure(StrEnum):
    MALFORMED = "malformed"
    UNKNOWN_CREDENTIAL = "unknown_credential"
    REVOKED_CREDENTIAL = "revoked_credential"
    WRONG_USER = "wrong_user"
    USER_HANDLE_MISMATCH = "user_handle_mismatch"
    CROSS_ORIGIN = "cross_origin"
    INVALID_ASSERTION = "invalid_assertion"
    USER_NOT_VERIFIED = "user_not_verified"
    CONCURRENT_USE = "concurrent_use"


class VerificationFailed(Exception):
    def __init__(self, reason: VerificationFailure, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class RelyingParty:
    id: str  # the exact host the page is served from, e.g. orbit-mac.tailXXXX.ts.net
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _HOSTNAME.fullmatch(self.id):
            raise ValueError("relying party id must be a lowercase host name, e.g. a.b.ts.net")
        if not self.name:
            raise ValueError("relying party name is required")

    @property
    def origin(self) -> str:
        return f"https://{self.id}"


@dataclass(frozen=True)
class RegistrationStart:
    challenge_id: str
    options: dict[str, Any]  # PublicKeyCredentialCreationOptions as JSON for the browser


def _val(x: Any) -> Any:
    """py_webauthn types some fields as enums but can return plain strings (decision 0001)."""
    return getattr(x, "value", x)


def _b64url_decode(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected a base64url string")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid base64url") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def _load_credential(credential: Any) -> dict[str, Any]:
    """Parse an untrusted PublicKeyCredential JSON into a dict, or raise ValueError."""
    if isinstance(credential, bytes):
        credential = credential.decode("utf-8")  # UnicodeDecodeError is a ValueError
    if isinstance(credential, str):
        credential = json.loads(
            credential, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant
        )
    if not isinstance(credential, Mapping):
        raise ValueError("credential must be a JSON object")
    data = dict(credential)
    if not isinstance(data.get("id"), str) or not isinstance(data.get("rawId"), str):
        raise ValueError("credential id and rawId must be strings")
    if not isinstance(data.get("response"), Mapping):
        raise ValueError("credential response must be an object")
    return data


def _is_cross_origin(data: Mapping[str, Any]) -> bool:
    """True if clientDataJSON says the ceremony ran in a cross-origin context."""
    client_data = json.loads(
        _b64url_decode(data["response"].get("clientDataJSON")),
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_constant,
    )
    if not isinstance(client_data, Mapping):
        raise ValueError("clientDataJSON must be an object")
    return client_data.get("crossOrigin") is True or "topOrigin" in client_data


def _validate_label(label: Any) -> str:
    if (
        not isinstance(label, str)
        or not label.strip()
        or len(label) > _LABEL_MAX
        or not label.isprintable()
    ):
        raise ValueError(f"label must be 1-{_LABEL_MAX} printable characters")
    return label.strip()


class WebAuthnVerifier:
    def __init__(self, relying_party: RelyingParty, credentials: CredentialStore) -> None:
        self._rp = relying_party
        self._credentials = credentials

    # -- registration ------------------------------------------------------------

    def begin_registration(
        self, user_id: str, enrollment_code: str, *, user_name: str
    ) -> RegistrationStart:
        """Consume a single-use enrolment code and return creation options."""
        challenge = self._credentials.start_registration(user_id, enrollment_code)
        options = generate_registration_options(
            rp_id=self._rp.id,
            rp_name=self._rp.name,
            user_id=challenge.user_handle,
            user_name=user_name,
            user_display_name=user_name,
            challenge=challenge.challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=_b64url_decode(cid))
                for cid in challenge.exclude_credential_ids
            ],
        )
        return RegistrationStart(challenge.challenge_id, json.loads(options_to_json(options)))

    def finish_registration(
        self, challenge_id: str, credential: Mapping[str, Any] | str | bytes, *, label: str
    ) -> CredentialRecord:
        label = _validate_label(label)
        # Consume first: every attempt, valid or not, uses up the challenge.
        user_id, expected_challenge = self._credentials.consume_registration_challenge(challenge_id)
        try:
            data = _load_credential(credential)
            cross_origin = _is_cross_origin(data)
        except ValueError as exc:
            raise EnrollmentRejected(EnrollmentRejection.MALFORMED, str(exc)) from exc
        if cross_origin:
            raise EnrollmentRejected(EnrollmentRejection.CROSS_ORIGIN)
        try:
            verified = verify_registration_response(
                credential=data,
                expected_challenge=expected_challenge,
                expected_rp_id=self._rp.id,
                expected_origin=self._rp.origin,
                require_user_verification=True,
            )
        except _LIBRARY_ERRORS as exc:
            raise EnrollmentRejected(EnrollmentRejection.VERIFICATION_FAILED, str(exc)) from exc
        if verified.user_verified is not True:
            raise EnrollmentRejected(EnrollmentRejection.VERIFICATION_FAILED, "user not verified")

        record = CredentialRecord(
            id=bytes_to_base64url(verified.credential_id),
            user_id=user_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            backed_up=bool(verified.credential_backed_up),
            device_type=str(_val(verified.credential_device_type)),
            label=label,
            created_at=self._credentials.now(),
        )
        self._credentials.add_credential(record)
        return record

    # -- authentication ------------------------------------------------------------

    def authentication_options(
        self, challenge: bytes, *, credential_ids: list[str]
    ) -> dict[str, Any]:
        """Request options for an approval challenge, limited to the bound credential(s)."""
        options = generate_authentication_options(
            rp_id=self._rp.id,
            challenge=challenge,
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=_b64url_decode(cid)) for cid in credential_ids
            ],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return json.loads(options_to_json(options))

    def verify(
        self,
        credential: Mapping[str, Any] | str | bytes,
        *,
        expected_challenge: bytes,
        user_id: str,
    ) -> VerifiedAssertion:
        try:
            data = _load_credential(credential)
        except ValueError as exc:
            raise VerificationFailed(VerificationFailure.MALFORMED, str(exc)) from exc

        record = self._credentials.get(data["rawId"])
        if record is None:
            raise VerificationFailed(VerificationFailure.UNKNOWN_CREDENTIAL)
        if record.revoked_at is not None:
            raise VerificationFailed(VerificationFailure.REVOKED_CREDENTIAL)
        if record.user_id != user_id:
            raise VerificationFailed(VerificationFailure.WRONG_USER)

        try:
            handle = data["response"].get("userHandle")
            presented_handle = None if handle is None else _b64url_decode(handle)
            cross_origin = _is_cross_origin(data)
        except ValueError as exc:
            raise VerificationFailed(VerificationFailure.MALFORMED, str(exc)) from exc
        if presented_handle is not None and presented_handle != self._credentials.user_handle(
            user_id
        ):
            raise VerificationFailed(VerificationFailure.USER_HANDLE_MISMATCH)
        if cross_origin:
            raise VerificationFailed(VerificationFailure.CROSS_ORIGIN)

        try:
            verified = verify_authentication_response(
                credential=data,
                expected_challenge=expected_challenge,
                expected_rp_id=self._rp.id,
                expected_origin=self._rp.origin,
                credential_public_key=record.public_key,
                credential_current_sign_count=record.sign_count,
                require_user_verification=True,
            )
        except _LIBRARY_ERRORS as exc:
            raise VerificationFailed(VerificationFailure.INVALID_ASSERTION, str(exc)) from exc
        if verified.user_verified is not True:
            raise VerificationFailed(VerificationFailure.USER_NOT_VERIFIED)

        if not self._credentials.update_sign_count(
            record.id, expected=record.sign_count, new=verified.new_sign_count
        ):
            raise VerificationFailed(VerificationFailure.CONCURRENT_USE)

        return VerifiedAssertion(
            challenge=expected_challenge,
            user_id=record.user_id,
            credential_id=record.id,
            user_verified=True,
        )
