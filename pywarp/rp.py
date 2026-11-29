import hashlib
import json
import re
import secrets
from collections.abc import Collection, Sequence
from datetime import datetime, timedelta, timezone
from typing import Literal, TypedDict
from urllib.parse import urlsplit

import cbor2

from .attestation import FIDOU2FAttestationStatement
from .authenticators import AuthenticatorData
from .backends import Challenge, ChallengeAccount, CredentialStorageBackend
from .cose import Algorithms
from .exceptions import VerificationError
from .prf import PRFInputs
from .util import b64url_decode, b64url_encode


class VerifiedAssertion(TypedDict):
    """Server account identifier (email) and base64url credential ID of a verified assertion."""

    verified: Literal[True]
    account_id: str
    credential_id: str


def _invalid_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}")


def _client_data(raw: bytes, expected_type: str) -> dict[str, object]:
    try:
        data = json.loads(raw.decode("utf-8-sig", errors="replace"), parse_constant=_invalid_json_constant)
    except ValueError as exc:
        raise VerificationError("Invalid client data JSON") from exc
    if not isinstance(data, dict) or data.get("type") != expected_type:
        raise VerificationError(f"Expected a {expected_type} response")
    return data


def _decode_challenge(challenge: object) -> bytes:
    if not isinstance(challenge, str):
        raise VerificationError("Missing or invalid ceremony challenge")
    try:
        value = b64url_decode(challenge)
    except ValueError as exc:
        raise VerificationError("Invalid challenge encoding") from exc
    if b64url_encode(value) != challenge:
        raise VerificationError("Invalid challenge encoding")
    return value


def _credential_descriptors(credential_ids: list[bytes]) -> list[dict[str, str]]:
    return [{"type": "public-key", "id": b64url_encode(credential_id)} for credential_id in credential_ids]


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
    To allow an embedded ceremony, configure its expected top-level origins.
    Older clients that omit topOrigin require a separate opt-in.
    """

    challenge_lifetime = timedelta(seconds=60)
    challenge_size = 32

    def __init__(
        self,
        rp_name: str,
        rp_id: str,
        credential_storage_backend: CredentialStorageBackend | None = None,
        *,
        expected_origins: Collection[str] | None = None,
        expected_top_origins: Collection[str] = (),
        allow_cross_origin_without_top_origin: bool = False,
        credential_algorithms: Sequence[int] = tuple(Algorithms),
    ) -> None:
        self.storage_backend = credential_storage_backend
        self._credential_algorithms = tuple(dict.fromkeys(Algorithms(value) for value in credential_algorithms))
        if not self._credential_algorithms:
            raise ValueError("At least one credential algorithm is required")
        self.rp_name = rp_name
        self._rp_id = _ascii_hostname(rp_id)
        origins = (f"https://{self.rp_id}",) if expected_origins is None else expected_origins
        self._expected_origins = frozenset(origins)
        self._expected_top_origins = frozenset(expected_top_origins)
        self._allow_cross_origin_without_top_origin = allow_cross_origin_without_top_origin
        if not self._expected_origins:
            raise ValueError("At least one expected origin is required")
        for origin in self._expected_origins | self._expected_top_origins:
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

    def _verify_rp_binding(self, client_data: dict[str, object], auth_data: AuthenticatorData) -> None:
        origin = client_data.get("origin")
        if not isinstance(origin, str) or origin not in self._expected_origins:
            raise VerificationError("Unexpected WebAuthn origin")
        cross_origin = client_data.get("crossOrigin", False)
        if not isinstance(cross_origin, bool):
            raise VerificationError("Cross-origin indicator must be a boolean")
        if "topOrigin" in client_data:
            top_origin = client_data["topOrigin"]
            if not cross_origin or not isinstance(top_origin, str) or top_origin not in self._expected_top_origins:
                raise VerificationError("Cross-origin topOrigin is not authorized")
        elif cross_origin and not self._allow_cross_origin_without_top_origin:
            raise VerificationError("Cross-origin ceremony requires an authorized topOrigin")
        if auth_data.rp_id_hash != hashlib.sha256(self.rp_id.encode("ascii")).digest():
            raise VerificationError("Unexpected authenticator RP ID hash")

    def _require_storage_backend(self) -> CredentialStorageBackend:
        if self.storage_backend is None:
            raise AttributeError("A credential storage backend is required")
        return self.storage_backend

    def get_registration_options(
        self,
        email: str,
        display_name: str | None = None,
        icon: str | None = None,
        *,
        session_id: str,
        prf: PRFInputs | None = None,
    ) -> dict[str, object]:
        """Get the options for registering a credential for the given email."""
        challenge = Challenge.for_session(secrets.token_bytes(self.challenge_size), session_id, "registration")
        backend = self._require_storage_backend()
        user_handle = backend.get_user_handle(email)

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
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in self._credential_algorithms],
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
            "excludeCredentials": _credential_descriptors(backend.get_credential_ids_for_user(email)),
            "attestation": "direct",
            "extensions": {"loc": True} if prf is None else {"loc": True, "prf": prf.as_json()},
        }

        backend.save_challenge(
            challenge,
            account=ChallengeAccount(email, user_handle=user_handle, algorithms=frozenset(self._credential_algorithms)),
            expires_at=datetime.now(timezone.utc) + self.challenge_lifetime,
        )
        return options

    def get_authentication_options(
        self, email: str, *, session_id: str, json_compatible: bool = False, prf: PRFInputs | None = None
    ) -> dict[str, object]:
        """Set json_compatible=True for PublicKeyCredential.parseRequestOptionsFromJSON()."""
        backend = self._require_storage_backend()
        credential_ids = backend.get_credential_ids_for_user(email)
        if not credential_ids or not all(credential_ids):
            raise VerificationError("No usable credentials for this account")
        challenge = Challenge.for_session(secrets.token_bytes(self.challenge_size), session_id, "authentication")

        options: dict[str, object] = {
            "challenge": b64url_encode(challenge.value) if json_compatible else challenge.value,
            "rpId": self.rp_id,
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
            "allowCredentials": _credential_descriptors(credential_ids),
        }
        if prf is not None:
            options["extensions"] = {"prf": prf.as_json(allowed_ids=credential_ids)}

        backend.save_challenge(
            challenge,
            account=ChallengeAccount(email, frozenset(credential_ids), backend.get_user_handle(email)),
            expires_at=datetime.now(timezone.utc) + self.challenge_lifetime,
        )
        return options

    # https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential
    def register(
        self, client_data_json: bytes, attestation_object: bytes, email: bytes, *, session_id: str
    ) -> dict[str, bool]:
        "Store the credential public key and related metadata on the server using the associated storage backend"
        authenticator_attestation_response = cbor2.loads(attestation_object)
        email_address = email.decode()
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email_address):
            raise VerificationError("Invalid email address")
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = _client_data(client_data_json, "webauthn.create")
        backend = self._require_storage_backend()
        challenge = Challenge.for_session(_decode_challenge(client_data.get("challenge")), session_id, "registration")
        account = backend.get_challenge_account(challenge)
        if account.email != email_address:
            raise VerificationError("Challenge belongs to another account")
        if account.user_handle != backend.get_user_handle(account.email):
            raise VerificationError("The account user handle has changed")
        authenticator_data = AuthenticatorData(authenticator_attestation_response["authData"])
        self._verify_rp_binding(client_data, authenticator_data)
        if not authenticator_data.user_present:
            raise VerificationError("Registration requires user presence")
        # If user verification is required for this registration,
        # verify that the User Verified bit of the flags in authData is set.
        if authenticator_attestation_response.get("fmt") != "fido-u2f":
            raise VerificationError("Unsupported attestation format")
        att_stmt = FIDOU2FAttestationStatement(authenticator_attestation_response["attStmt"])
        attestation = att_stmt.validate(
            authenticator_data, rp_id_hash=authenticator_data.rp_id_hash, client_data_hash=client_data_hash
        )
        credential = attestation.credential
        if credential.public_key.algorithm not in account.algorithms:
            raise VerificationError("Credential algorithm was not offered for this registration")
        backend.consume_challenge(challenge, email=account.email)
        backend.add_credential_for_user(email=account.email, credential=credential)
        return {"registered": True}

    # https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion
    def verify(
        self,
        authenticator_data: bytes,
        client_data_json: bytes,
        signature: bytes,
        user_handle: bytes | None,
        raw_id: bytes,
        email: bytes | None = None,
        *,
        session_id: str,
    ) -> VerifiedAssertion:
        "Ascertain the validity of credentials supplied by the client user agent via navigator.credentials.get()"
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = _client_data(client_data_json, "webauthn.get")
        backend = self._require_storage_backend()
        challenge = Challenge.for_session(_decode_challenge(client_data.get("challenge")), session_id, "authentication")
        account = backend.get_challenge_account(challenge)
        if email is not None and email != account.email.encode():
            raise VerificationError("Challenge belongs to another account")
        if not raw_id or raw_id not in account.credential_ids:
            raise VerificationError("Credential ID does not match the issued challenge")
        if account.user_handle is None or account.user_handle != backend.get_user_handle(account.email):
            raise VerificationError("The account user handle has changed")
        if user_handle is not None and user_handle != account.user_handle:
            raise VerificationError("User handle does not match the challenge account")
        auth_data = AuthenticatorData(authenticator_data)
        self._verify_rp_binding(client_data, auth_data)
        if not auth_data.user_present:
            raise VerificationError("Authentication requires user presence")
        credential = backend.get_credential_for_user(account.email, raw_id)
        if credential.id != raw_id:
            raise VerificationError("Credential ID does not match the stored credential")
        credential.verify(signature, auth_data.raw_auth_data + client_data_hash)
        # signature counter check
        backend.consume_challenge(challenge, email=account.email)
        return {
            "verified": True,
            "account_id": account.email,
            "credential_id": b64url_encode(credential.id).rstrip("="),
        }
