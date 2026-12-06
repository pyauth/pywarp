import hashlib
import json
import re
import secrets
import sys
from collections.abc import Collection, Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Literal, NotRequired
from urllib.parse import urlsplit

import cbor2

from ._cbor import MAX_FIELD_BYTES, load_cbor
from .android import verify_android_key
from .attestation import FIDOU2FAttestationStatement, verify_packed
from .authenticators import AuthenticatorData
from .backends import AccountSnapshot, Challenge, CredentialStorageBackend
from .cose import _supported_credential_algorithms
from .exceptions import AttestationError, AuthenticatorDataError, ChallengeError, ClientDataError, CredentialError
from .prf import PRFInputs
from .tpm import verify_tpm_attestation
from .trust import CertificateTrust
from .util import b64url_decode, b64url_encode

if sys.version_info >= (3, 12):
    from typing import TypedDict
else:
    # Pydantic needs the backport to generate FastAPI schemas on Python 3.11.
    from typing_extensions import TypedDict

_CREDENTIAL_ALGORITHMS = _supported_credential_algorithms()


class _RelyingPartyEntity(TypedDict):
    id: str
    name: str


class _UserEntity(TypedDict):
    id: str
    name: str
    displayName: str


class _CredentialParameter(TypedDict):
    type: Literal["public-key"]
    alg: int


class _CredentialDescriptor(TypedDict):
    type: Literal["public-key"]
    id: str


class _AuthenticatorSelection(TypedDict):
    residentKey: Literal["preferred"]
    userVerification: NotRequired[Literal["required"]]


class RegistrationOptions(TypedDict):
    """JSON options returned by start_registration for navigator.credentials.create()."""

    challenge: str
    rp: _RelyingPartyEntity
    user: _UserEntity
    pubKeyCredParams: list[_CredentialParameter]
    timeout: int
    excludeCredentials: list[_CredentialDescriptor]
    authenticatorSelection: _AuthenticatorSelection
    attestation: Literal["direct", "none"]
    extensions: NotRequired[dict[str, object]]


class AuthenticationOptions(TypedDict):
    """JSON options returned by start_authentication for navigator.credentials.get()."""

    challenge: str
    rpId: str
    timeout: int
    allowCredentials: NotRequired[list[_CredentialDescriptor]]
    userVerification: NotRequired[Literal["required"]]
    extensions: NotRequired[dict[str, object]]


class CredentialIdentity(TypedDict):
    """PyWARP's result identifying the credential and account after registration or authentication.

    Two credentials enrolled to one account share its ``email`` and ``user_handle``.
    Each has its own ``credential_id``. Use the handle and credential ID to store
    a user-chosen name for each sign-in method. Both IDs are unpadded base64url
    strings. ``public_key_algorithm`` identifies the credential's signing algorithm
    by its integer COSE identifier.
    """

    email: str
    user_handle: str
    credential_id: str
    public_key_algorithm: int


def _credential_identity(email: str, *, user_handle: bytes, credential_id: bytes, algorithm: int) -> CredentialIdentity:
    return {
        "email": email,
        "user_handle": b64url_encode(user_handle),
        "credential_id": b64url_encode(credential_id),
        "public_key_algorithm": algorithm,
    }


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


def _credential_descriptors(credential_ids: Collection[bytes]) -> list[_CredentialDescriptor]:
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
    """Start and finish WebAuthn registration and authentication ceremonies.

    Each start method generates a fresh random challenge and returns options to send
    to the browser. Pass the same application-issued ``session_id`` to start and finish.
    It can identify the browser's application session or one pending action in it.
    The finish method verifies the response against the challenge saved for that
    ``session_id`` and returns a ``CredentialIdentity``.

    Your website is the relying party (RP). Configure ``rp_id`` with the domain
    you want the credentials to work on. For example, a page at
    ``https://login.example.org:8443`` can use ``login.example.org`` or its parent
    ``example.org`` as the RP ID. Use the ASCII form for internationalized domains.
    PyWARP also checks the origin of the page, including its scheme and port.
    The default is ``https://<rp_id>``. Set ``expected_origins`` to the HTTPS origins
    you serve when they differ from the default.

    Registration requests and accepts `none` attestation by default. Configuring
    trusted certificates or self-attestation requests direct attestation. Set
    `allow_none_attestation=True` to also accept a response without attestation
    in that configuration.

    Set ``require_user_verification=True`` to require the user verification flag
    during every registration and authentication. Individual calls can also require
    this check. The authenticator can verify the user with Touch ID, a PIN, or another
    supported method. The flag records only whether user verification succeeded.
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
        attestation_trust: Mapping[str, CertificateTrust] | None = None,
        allow_none_attestation: bool | None = None,
        allow_self_attestation: bool = False,
    ) -> None:
        if credential_storage_backend is None:
            raise TypeError("A credential storage backend is required")
        self.storage_backend = credential_storage_backend
        self.require_user_verification = require_user_verification
        self.rp_name = rp_name
        self._attestation_trust = dict(attestation_trust or {})
        self._allow_self_attestation = allow_self_attestation
        self._attestation: Literal["direct", "none"] = (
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
        if "topOrigin" in client_data and client_data["topOrigin"] != origin:
            raise ClientDataError("Unexpected WebAuthn top origin")
        if auth_data.rp_id_hash != hashlib.sha256(self.rp_id.encode("ascii")).digest():
            raise AuthenticatorDataError("Unexpected authenticator RP ID hash")

    def _new_challenge(self, session_id: str, *, purpose: Literal["registration", "authentication"]) -> Challenge:
        return Challenge.for_session(secrets.token_bytes(self.challenge_size), session_id=session_id, purpose=purpose)

    def _requires_uv(self, requested: bool, *, account: AccountSnapshot | None = None) -> bool:
        return (
            self.require_user_verification or requested or (account is not None and account.require_user_verification)
        )

    def _save_challenge(self, challenge: Challenge, *, account: AccountSnapshot) -> None:
        self.storage_backend.save_challenge(
            challenge, account=account, expires_at=datetime.now(timezone.utc) + self.challenge_lifetime
        )

    def start_registration(
        self,
        email: str,
        *,
        session_id: str,
        display_name: str | None = None,
        require_user_verification: bool = False,
        prf: PRFInputs | None = None,
    ) -> RegistrationOptions:
        """Save a registration challenge and return creation options for the browser.

        Use this for signup or to add another credential to an authorized account.
        The email identifies the account. The browser can show ``display_name`` as
        the account's name. PyWARP includes its enrolled credential IDs in
        ``excludeCredentials`` and asks the authenticator to prefer a discoverable
        credential (a passkey). Registration also accepts non-discoverable credentials.
        Set ``require_user_verification=True`` to require a local user check such
        as a PIN or fingerprint during registration.
        """
        challenge = self._new_challenge(session_id, purpose="registration")
        backend = self.storage_backend
        user_handle = backend.get_or_create_user_handle(email)
        if not isinstance(user_handle, bytes) or not 1 <= len(user_handle) <= 64 or user_handle == email.encode():
            raise CredentialError("Enrollment requires an opaque user handle of 1 to 64 bytes")

        account = AccountSnapshot(
            email, user_handle=user_handle, require_user_verification=self._requires_uv(require_user_verification)
        )
        selection: _AuthenticatorSelection = {"residentKey": "preferred"}
        if account.require_user_verification:
            selection["userVerification"] = "required"
        options: RegistrationOptions = {
            "challenge": b64url_encode(challenge.value),
            "rp": {
                "name": self.rp_name,
                "id": self.rp_id,
            },
            "user": {
                "id": b64url_encode(user_handle),
                "name": email,
                "displayName": display_name if display_name else email,
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in _CREDENTIAL_ALGORITHMS],
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
            "excludeCredentials": _credential_descriptors(backend.get_credential_ids_for_user(email)),
            "authenticatorSelection": selection,
            "attestation": self._attestation,
        }
        if prf is not None:
            options["extensions"] = {"prf": prf.as_json()}

        self._save_challenge(challenge, account=account)
        return options

    def start_authentication(
        self,
        email: str,
        *,
        session_id: str,
        credential_ids: Collection[bytes] | None = None,
        require_user_verification: bool = False,
        prf: PRFInputs | None = None,
    ) -> AuthenticationOptions:
        """Save an authentication challenge for the account and return request options for the browser.

        By default, the browser receives no credential IDs and can offer discoverable
        credentials. PyWARP checks that the selected credential belongs to this
        account. Set ``require_user_verification=True`` to require the
        authenticator to verify the user.

        To use a non-discoverable credential, supply its ID in ``credential_ids``.
        This exposes the supplied IDs to the browser, so use the account's enrolled
        IDs after the application has established the account, for example with a
        password. IDs in per-credential PRF inputs are also visible to the browser.
        Omit ``credential_ids`` or pass ``None`` for the default. Passing an empty
        collection raises ``ValueError`` before a challenge is issued.

        .. code-block:: python

           ids = backend.get_credential_ids_for_user(email)
           if ids:
               options = rp.start_authentication(email, session_id=session_id, credential_ids=ids)
        """
        if credential_ids is not None and not credential_ids:
            raise ValueError("credential_ids must contain at least one credential ID")
        backend = self.storage_backend
        challenge = self._new_challenge(session_id, purpose="authentication")

        options: AuthenticationOptions = {
            "challenge": b64url_encode(challenge.value),
            "rpId": self.rp_id,
            "timeout": int(self.challenge_lifetime.total_seconds() * 1000),
        }
        if credential_ids is None and prf is not None and prf.eval_by_credential:
            credential_ids = prf.eval_by_credential.keys()
        account = backend.get_authentication_account(email)
        eligible_ids = account.credential_ids
        if credential_ids is not None:
            options["allowCredentials"] = _credential_descriptors(credential_ids)
            eligible_ids = eligible_ids.intersection(credential_ids)
        if prf is not None:
            options["extensions"] = {"prf": prf.as_json(allowed_ids=credential_ids or ())}

        snapshot = replace(
            account,
            credential_ids=eligible_ids,
            require_user_verification=self._requires_uv(require_user_verification, account=account),
        )
        if snapshot.require_user_verification:
            options["userVerification"] = "required"
        self._save_challenge(challenge, account=snapshot)
        return options

    # https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential
    def finish_registration(
        self,
        credential_json: Mapping[str, object],
        *,
        expected_email: str,
        session_id: str,
        require_user_verification: bool = False,
    ) -> CredentialIdentity:
        """Store the credential's ID and public key and return its account and credential identity.

        Pass the parsed ``credential.toJSON()`` result from the browser, the session
        ID used at the start, and the account currently authorized to enroll.
        The saved challenge must belong to ``expected_email``. The manager, the
        issued challenge or this call can require authenticator user verification.
        """
        if not re.match(r"[^@]+@[^@]+\.[^@]+", expected_email):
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
        if account.email != expected_email:
            raise CredentialError("Challenge belongs to another account")
        user_handle = backend.get_or_create_user_handle(account.email)
        if account.user_handle != user_handle:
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
        backend.add_credential_for_user(
            email=account.email, credential=credential, sign_count=authenticator_data.signature_counter
        )
        return _credential_identity(
            account.email, user_handle=user_handle, credential_id=raw_id, algorithm=credential.public_key.algorithm
        )

    # https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion
    def finish_authentication(
        self,
        credential_json: Mapping[str, object],
        *,
        session_id: str,
        expected_email: str | None = None,
        require_user_verification: bool = False,
    ) -> CredentialIdentity:
        """Verify the signed authentication response (the assertion) and return a ``CredentialIdentity``.

        Pass the parsed ``credential.toJSON()`` result and the session ID used at
        the start. For MFA or step-up, pass the account being authorized as
        ``expected_email``. Require user verification at the start to prompt the
        authenticator. A sensitive endpoint can also require it here. Verification
        always enforces the requirements saved with the challenge.

        When PRF results are used for client-side encryption, remove
        ``clientExtensionResults.prf.results`` in the browser before sending the credential.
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
        if expected_email is not None and expected_email != account.email:
            raise CredentialError("Challenge belongs to another account")
        if raw_id not in account.credential_ids:
            raise ChallengeError("Credential ID does not match the issued challenge")
        if account.user_handle is None or account.user_handle != backend.get_or_create_user_handle(account.email):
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
        return _credential_identity(
            account.email,
            user_handle=account.user_handle,
            credential_id=raw_id,
            algorithm=credential.public_key.algorithm,
        )
