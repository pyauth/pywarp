import hashlib
import json
import re
import secrets
from collections.abc import Collection, Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Literal, TypedDict
from urllib.parse import urlsplit

import cbor2

from ._cbor import MAX_FIELD_BYTES, load_cbor
from .android import verify_android_key
from .attestation import FIDOU2FAttestationStatement, verify_packed
from .authenticators import AuthenticatorData
from .backends import Challenge, ChallengeAccount, CredentialStorageBackend
from .cose import _supported_credential_algorithms
from .exceptions import AttestationError, AuthenticatorDataError, ChallengeError, ClientDataError, CredentialError
from .prf import PRFInputs
from .tpm import verify_tpm_attestation
from .trust import CertificateTrust
from .util import b64url_decode, b64url_encode

_CREDENTIAL_ALGORITHMS = _supported_credential_algorithms()
_REGISTRATION_EMAIL = re.compile(r"[^@]+@[^@]+\.[^@]+")


class _AuthenticationOptions(TypedDict, total=False):
    challenge: str
    rpId: str
    timeout: int
    allowCredentials: list[dict[str, str]]
    userVerification: Literal["required"]
    extensions: dict[str, object]


class VerifiedAssertion(TypedDict):
    """Account email and base64url credential ID from a verified assertion."""

    verified: Literal[True]
    email: str
    credential_id: str


def _invalid_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}")


def _client_data(raw: bytes, *, expected_type: str) -> dict[str, object]:
    try:
        data = json.loads(raw.decode("utf-8-sig", errors="replace"), parse_constant=_invalid_json_constant)
    except (ValueError, RecursionError) as exc:
        raise ClientDataError("Invalid client data JSON") from exc
    if not isinstance(data, dict) or data.get("type") != expected_type:
        raise ClientDataError(f"Expected a {expected_type} response")
    return data


def _decode_base64url(value: str) -> bytes:
    decoded = b64url_decode(value)
    if b64url_encode(decoded) != value:
        raise ValueError("Expected unpadded base64url")
    return decoded


def _decode_challenge(challenge: object) -> bytes:
    if not isinstance(challenge, str):
        raise ChallengeError("Missing or invalid ceremony challenge")
    try:
        return _decode_base64url(challenge)
    except ValueError as exc:
        raise ChallengeError("Invalid challenge encoding") from exc


def _credential_descriptors(credential_ids: Collection[bytes]) -> list[dict[str, str]]:
    return [{"type": "public-key", "id": b64url_encode(credential_id)} for credential_id in credential_ids]


def _credential_bytes(fields: Mapping[str, object], *, member: str) -> bytes:
    value = fields.get(member)
    if not isinstance(value, str):
        raise CredentialError(f"Expected a base64url string for {member}")
    if len(value) > (4 * MAX_FIELD_BYTES + 2) // 3:
        raise CredentialError(f"{member} exceeds the size limit")
    try:
        return _decode_base64url(value)
    except ValueError as exc:
        raise CredentialError(f"Invalid base64url encoding for {member}") from exc


def _credential_response(credential: Mapping[str, object]) -> tuple[bytes, Mapping[str, object]]:
    if not isinstance(credential, Mapping) or credential.get("type") != "public-key":
        raise CredentialError("Expected a public-key credential")
    raw_id = _credential_bytes(credential, member="rawId")
    if not raw_id or credential.get("id") != credential["rawId"]:
        raise CredentialError("Credential id and rawId must identify the same credential")
    response = credential.get("response")
    if not isinstance(response, Mapping):
        raise CredentialError("Expected a credential response object")
    return raw_id, response


def _decode_attestation(data: bytes) -> tuple[str, bytes, dict[str, object]]:
    stream = BytesIO(data)
    try:
        obj = load_cbor(stream, max_bytes=MAX_FIELD_BYTES, string_keys_only=True)
    except cbor2.CBORDecodeError as exc:
        raise AttestationError("Invalid CBOR attestation object") from exc
    if stream.read(1) or not isinstance(obj, dict):
        raise AttestationError("Expected one CBOR map for the attestation object")
    try:
        fmt, auth_data, statement = obj["fmt"], obj["authData"], obj["attStmt"]
    except KeyError as exc:
        raise AttestationError("Missing required attestation object member") from exc
    if not isinstance(fmt, str) or not isinstance(auth_data, bytes) or not isinstance(statement, dict):
        raise AttestationError("Invalid attestation object member type")
    if not all(isinstance(key, str) for key in statement):
        raise AttestationError("Invalid attestation statement key")
    return fmt, auth_data, statement


def _ascii_hostname(hostname: str) -> str:
    if not hostname or not hostname.isascii() or not all(c.isalnum() or c in ".-" for c in hostname):
        raise ValueError("Configure the ASCII DNS hostname, using punycode for internationalized names")
    # With ASCII input the standard codec checks label lengths without remapping Unicode characters.
    return hostname.encode("idna").decode("ascii").lower()


class RelyingPartyManager:
    """Configure the RP ID and allowed web origins from trusted application settings.

    Use the browser's ASCII hostname (punycode for internationalized domains).
    The default expected origin is `https://<rp_id>`. To serve multiple origins or
    a non-default port, provide their serialized HTTPS origins in `expected_origins`.

    Registration requests and accepts `none` attestation by default. Configuring
    trusted certificates or self-attestation requests direct attestation. Set
    `allow_none_attestation=True` to also accept a response without attestation
    in that configuration.

    Set ``require_user_verification=True`` for passwordless sign-in to require
    authenticator user verification for every enrollment and authentication.
    Individual calls can also require verification when the manager default is off.

    Set ``require_resident_key=True`` to request a discoverable credential at registration
    so a user can sign in from a fresh browser with a security key or platform authenticator.
    For public sign-up, ``new_accounts_only=True`` limits enrollment to the first credential
    for an email. The storage backend must implement ``add_initial_credential_for_user``.
    """

    challenge_lifetime = timedelta(seconds=60)
    challenge_size = 32

    def __init__(
        self,
        rp_name: str,
        *,
        rp_id: str,
        credential_storage_backend: CredentialStorageBackend,
        expected_origins: Collection[str] | None = None,
        require_user_verification: bool = False,
        require_resident_key: bool = False,
        new_accounts_only: bool = False,
        attestation_trust: Mapping[str, CertificateTrust] | None = None,
        allow_none_attestation: bool | None = None,
        allow_self_attestation: bool = False,
    ) -> None:
        if credential_storage_backend is None:
            raise TypeError("A credential storage backend is required")
        self.storage_backend = credential_storage_backend
        self.require_user_verification = require_user_verification
        self.require_resident_key = require_resident_key
        self.new_accounts_only = new_accounts_only
        self.rp_name = rp_name
        self._attestation_trust = dict(attestation_trust or {})
        self._allow_self_attestation = allow_self_attestation
        self._attestation = (
            "direct" if self._attestation_trust or allow_self_attestation or allow_none_attestation is False else "none"
        )
        self._allow_none_attestation = (
            self._attestation == "none" if allow_none_attestation is None else allow_none_attestation
        )
        self._rp_id = _ascii_hostname(rp_id)
        origins = (f"https://{self.rp_id}",) if expected_origins is None else expected_origins
        self._expected_origins = frozenset(origins)
        if not self._expected_origins:
            raise ValueError("At least one expected origin is required")
        for origin in self._expected_origins:
            parts = urlsplit(origin)
            if parts.scheme != "https" or not parts.hostname:
                raise ValueError("Expected a serialized HTTPS origin")
            hostname = _ascii_hostname(parts.hostname)
            port = "" if parts.port in (None, 443) else f":{parts.port}"
            if origin != f"https://{hostname}{port}":
                raise ValueError("Expected a serialized HTTPS origin")

    @property
    def rp_id(self) -> str:
        return self._rp_id

    def _verify_rp_binding(self, client_data: dict[str, object], *, auth_data: AuthenticatorData) -> None:
        origin = client_data.get("origin")
        if not isinstance(origin, str) or origin not in self._expected_origins:
            raise ClientDataError("Unexpected WebAuthn origin")
        if client_data.get("crossOrigin", False) is not False:
            raise ClientDataError("Unsupported WebAuthn origin")
        if auth_data.rp_id_hash != hashlib.sha256(self.rp_id.encode("ascii")).digest():
            raise AuthenticatorDataError("Unexpected authenticator RP ID hash")

    def _new_challenge(self, session_id: str, *, purpose: Literal["registration", "authentication"]) -> Challenge:
        return Challenge.for_session(secrets.token_bytes(self.challenge_size), session_id=session_id, purpose=purpose)

    def _requires_uv(self, requested: bool, *, account: ChallengeAccount | None = None) -> bool:
        return (
            self.require_user_verification or requested or (account is not None and account.require_user_verification)
        )

    def _save_challenge(
        self, challenge: Challenge, *, account: ChallengeAccount, require_user_verification: bool
    ) -> None:
        backend = self.storage_backend
        expires_at = datetime.now(timezone.utc) + self.challenge_lifetime
        if require_user_verification:
            backend.save_challenge(challenge, account=account, expires_at=expires_at, require_user_verification=True)
        else:
            # Existing backends can continue issuing attempts under the default policy.
            backend.save_challenge(challenge, account=account, expires_at=expires_at)

    def get_registration_options(
        self,
        email: str,
        *,
        display_name: str | None = None,
        icon: str | None = None,
        session_id: str,
        require_user_verification: bool = False,
        prf: PRFInputs | None = None,
    ) -> dict[str, object]:
        """Prefer a discoverable credential for email-first sign-in.

        Set ``require_user_verification=True`` to request and enforce UV for this registration.
        """
        challenge = self._new_challenge(session_id, purpose="registration")
        require_user_verification = self._requires_uv(require_user_verification)
        backend = self.storage_backend
        if self.new_accounts_only and not _REGISTRATION_EMAIL.fullmatch(email):
            raise CredentialError("Invalid email address")
        user_handle = backend.get_user_handle(email)
        if not isinstance(user_handle, bytes) or not 1 <= len(user_handle) <= 64 or user_handle == email.encode():
            raise CredentialError("Enrollment requires an opaque user handle of 1 to 64 bytes")
        enrolled_ids = backend.get_credential_ids_for_user(email)
        if self.new_accounts_only and enrolled_ids:
            raise CredentialError("This account already has a credential")

        selection: dict[str, object] = {"residentKey": "preferred"}
        if self.require_resident_key:
            selection.update(residentKey="required", requireResidentKey=True)
        if require_user_verification:
            selection["userVerification"] = "required"
        options: dict[str, object] = {
            "challenge": b64url_encode(challenge.value),
            "rp": {
                "name": self.rp_name,
                "id": self.rp_id,
            },
            "user": {
                "id": b64url_encode(user_handle),
                "name": email,
                "displayName": display_name if display_name else email,
                "icon": icon,
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in _CREDENTIAL_ALGORITHMS],
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
            "excludeCredentials": _credential_descriptors(enrolled_ids),
            "authenticatorSelection": selection,
            "attestation": self._attestation,
        }
        if prf is not None:
            options["extensions"] = {"prf": prf.as_json()}

        self._save_challenge(
            challenge,
            account=ChallengeAccount(email, user_handle=user_handle),
            require_user_verification=require_user_verification,
        )
        return options

    def get_authentication_options(
        self,
        email: str,
        *,
        session_id: str,
        credential_ids: Collection[bytes] | None = None,
        require_user_verification: bool = False,
        prf: PRFInputs | None = None,
    ) -> _AuthenticationOptions:
        """Start email-first sign-in with a discoverable credential.

        By default, every email receives the same options apart from a fresh
        challenge. PyWARP checks that the credential belongs to that account at sign-in.
        Set ``require_user_verification=True`` to require the UV flag in the signed assertion.

        Once the application has established the account (for example, by checking a
        password), it can supply credential IDs for non-discoverable security keys.
        IDs supplied here or in per-credential PRF inputs are visible to the browser.
        Passing an empty collection raises ``ValueError`` before a challenge is issued.
        Omit ``credential_ids`` or pass ``None`` to use the default selection.

        .. code-block:: python

           ids = backend.get_credential_ids_for_user(email)
           if ids:
               options = rp.get_authentication_options(email, session_id=session_id, credential_ids=ids)
        """
        if credential_ids is not None and not credential_ids:
            raise ValueError("credential_ids must contain at least one credential ID")
        backend = self.storage_backend
        challenge = self._new_challenge(session_id, purpose="authentication")

        options: _AuthenticationOptions = {
            "challenge": b64url_encode(challenge.value),
            "rpId": self.rp_id,
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
        }
        if credential_ids is None and prf is not None and prf.eval_by_credential:
            credential_ids = prf.eval_by_credential.keys()
        account = backend.get_authentication_account(email)
        if credential_ids is not None:
            options["allowCredentials"] = _credential_descriptors(credential_ids)
            account = replace(account, email=email, credential_ids=account.credential_ids.intersection(credential_ids))
        if prf is not None:
            options["extensions"] = {"prf": prf.as_json(allowed_ids=credential_ids or ())}

        require_user_verification = self._requires_uv(require_user_verification, account=account)
        if require_user_verification:
            options["userVerification"] = "required"
        self._save_challenge(challenge, account=account, require_user_verification=require_user_verification)
        return options

    # https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential
    def register(
        self,
        credential_json: Mapping[str, object],
        *,
        email: str,
        session_id: str,
        require_user_verification: bool = False,
    ) -> dict[str, bool]:
        """Register the credential returned by ``navigator.credentials.create()`` for the supplied email.

        Pass the parsed JSON body produced by the browser's ``credential.toJSON()``.
        PyWARP decodes the base64url fields and uses the original client data bytes.
        The server enforces UV if the issued challenge or this endpoint requires it.

        .. code-block:: python

           rp.register(credential_json, email=email, session_id=session_id)
        """
        if not _REGISTRATION_EMAIL.match(email):
            raise CredentialError("Invalid email address")
        raw_id, response = _credential_response(credential_json)
        client_data_json = _credential_bytes(response, member="clientDataJSON")
        attestation_object = _credential_bytes(response, member="attestationObject")
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = _client_data(client_data_json, expected_type="webauthn.create")
        backend = self.storage_backend
        challenge = Challenge.for_session(
            _decode_challenge(client_data.get("challenge")), session_id=session_id, purpose="registration"
        )
        account = backend.get_challenge_account(challenge)
        if account.email != email:
            raise CredentialError("Challenge belongs to another account")
        if account.user_handle != backend.get_user_handle(account.email):
            raise CredentialError("The account user handle has changed")
        fmt, auth_data, statement = _decode_attestation(attestation_object)
        authenticator_data = AuthenticatorData(auth_data)
        self._verify_rp_binding(client_data, auth_data=authenticator_data)
        if not authenticator_data.user_present:
            raise AuthenticatorDataError("Registration requires user presence")
        if self._requires_uv(require_user_verification, account=account) and (
            not authenticator_data.user_verified or fmt == "fido-u2f"
        ):
            raise AuthenticatorDataError("Registration requires user verification")
        if fmt == "none":
            if not self._allow_none_attestation:
                raise AttestationError("None attestation is disabled")
            if statement or authenticator_data.credential is None:
                raise AttestationError("Invalid none attestation")
            credential = authenticator_data.credential
        elif fmt == "packed":
            credential = verify_packed(
                statement,
                auth_data=authenticator_data,
                client_data_hash=client_data_hash,
                allow_self=self._allow_self_attestation,
                trust=self._attestation_trust.get("packed"),
            )
        elif fmt == "fido-u2f":
            trust = self._attestation_trust.get("fido-u2f")
            if trust is None:
                raise AttestationError("Configure trusted attestation certificates for fido-u2f")
            att_stmt = FIDOU2FAttestationStatement(statement, trust=trust)
            attestation = att_stmt.validate(
                authenticator_data, rp_id_hash=authenticator_data.rp_id_hash, client_data_hash=client_data_hash
            )
            credential = attestation.credential
        elif fmt == "tpm":
            trust = self._attestation_trust.get("tpm")
            if trust is None or authenticator_data.credential is None:
                raise AttestationError("Configure trusted certificates for TPM attestation")
            chain = verify_tpm_attestation(statement, auth_data=authenticator_data, client_data_hash=client_data_hash)
            trust.verify(chain)
            credential = authenticator_data.credential
        elif fmt == "android-key":
            credential = verify_android_key(
                statement,
                auth_data=authenticator_data,
                client_data_hash=client_data_hash,
                trust=self._attestation_trust.get("android-key"),
            )
        else:
            raise AttestationError("Unsupported attestation format")
        if credential.id != raw_id:
            raise CredentialError("Credential ID does not match the attested credential")
        if credential.public_key.algorithm not in _CREDENTIAL_ALGORITHMS:
            raise CredentialError("Credential algorithm was not offered for this registration")
        backend.consume_challenge(challenge, email=account.email)
        add_credential = (
            backend.add_initial_credential_for_user if self.new_accounts_only else backend.add_credential_for_user
        )
        add_credential(email=account.email, credential=credential, sign_count=authenticator_data.signature_counter)
        return {"registered": True}

    # https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion
    def verify(
        self,
        credential_json: Mapping[str, object],
        *,
        email: str | None = None,
        session_id: str,
        require_user_verification: bool = False,
    ) -> VerifiedAssertion:
        """Verify the browser assertion and return the account bound to the challenge.

        Pass the parsed ``credential.toJSON()`` result from ``navigator.credentials.get()``.
        Set ``require_user_verification=True`` for an endpoint that requires signed UV
        on every assertion. A challenge issued with required UV always enforces it.
        If PRF results are used for client-side encryption, remove
        ``clientExtensionResults.prf.results`` in the browser before sending the credential.

        .. code-block:: python

           assertion = rp.verify(credential_json, session_id=session_id)
           email = assertion["email"]
        """
        raw_id, response = _credential_response(credential_json)
        client_data_json = _credential_bytes(response, member="clientDataJSON")
        authenticator_data = _credential_bytes(response, member="authenticatorData")
        signature = _credential_bytes(response, member="signature")
        user_handle = (
            _credential_bytes(response, member="userHandle") if response.get("userHandle") is not None else None
        )
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = _client_data(client_data_json, expected_type="webauthn.get")
        backend = self.storage_backend
        challenge = Challenge.for_session(
            _decode_challenge(client_data.get("challenge")), session_id=session_id, purpose="authentication"
        )
        account = backend.get_challenge_account(challenge)
        if email is not None and email != account.email:
            raise CredentialError("Challenge belongs to another account")
        if raw_id not in account.credential_ids:
            raise ChallengeError("Credential ID does not match the issued challenge")
        if account.user_handle is None or account.user_handle != backend.get_user_handle(account.email):
            raise CredentialError("The account user handle has changed")
        if user_handle is not None and user_handle != account.user_handle:
            raise CredentialError("User handle does not match the challenge account")
        auth_data = AuthenticatorData(authenticator_data)
        self._verify_rp_binding(client_data, auth_data=auth_data)
        if not auth_data.user_present:
            raise AuthenticatorDataError("Authentication requires user presence")
        if self._requires_uv(require_user_verification, account=account) and not auth_data.user_verified:
            raise AuthenticatorDataError("Authentication requires user verification")
        credential = backend.get_credential_for_user(account.email, credential_id=raw_id)
        if credential.id != raw_id:
            raise CredentialError("Credential ID does not match the stored credential")
        credential.verify(signature, signed_data=auth_data.raw_auth_data + client_data_hash)
        backend.complete_assertion(
            challenge, email=account.email, credential=credential, sign_count=auth_data.signature_counter
        )
        return {
            "verified": True,
            "email": account.email,
            "credential_id": b64url_encode(credential.id).rstrip("="),
        }
