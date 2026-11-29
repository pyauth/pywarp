import hashlib
import json
import re
import secrets

import cbor2

from .attestation import FIDOU2FAttestationStatement
from .authenticators import AuthenticatorData
from .backends import CredentialStorageBackend
from .cose import Algorithms
from .util import b64_encode, b64url_decode


class RelyingPartyManager:
    def __init__(
        self, rp_name: str, rp_id: str | None = None, credential_storage_backend: CredentialStorageBackend | None = None
    ) -> None:
        self.storage_backend = credential_storage_backend
        self.rp_name = rp_name
        self.rp_id = rp_id

    def _require_storage_backend(self) -> CredentialStorageBackend:
        if self.storage_backend is None:
            raise AttributeError("A credential storage backend is required")
        return self.storage_backend

    def get_registration_options(
        self, email: str, display_name: str | None = None, icon: str | None = None
    ) -> dict[str, object]:
        "Get challenge parameters that will be passed to the user agent's navigator.credentials.get() method"
        challenge = secrets.token_bytes(32)

        options: dict[str, object] = {
            "challenge": b64_encode(challenge),
            "rp": {
                "name": self.rp_name,
                "id": self.rp_id,
            },
            "user": {
                "id": b64_encode(email.encode()),
                "name": email,
                "displayName": display_name if display_name else email,
                "icon": icon,
            },
            "pubKeyCredParams": [
                {"type": "public-key", "alg": Algorithms.ES256},
                {"type": "public-key", "alg": Algorithms.ES384},
                {"type": "public-key", "alg": Algorithms.ES512},
            ],
            "timeout": 60 * 1000,
            "excludeCredentials": [],
            "attestation": "direct",
            "extensions": {"loc": True},
        }

        self._require_storage_backend().save_challenge_for_user(email=email, challenge=challenge, type="registration")
        return options

    def get_authentication_options(self, email: str) -> dict[str, object]:
        backend = self._require_storage_backend()
        credential = backend.get_credential_by_email(email)
        if credential.id is None:
            raise TypeError("The stored credential is missing its ID")
        challenge = secrets.token_bytes(32)

        options: dict[str, object] = {
            "challenge": challenge,
            "timeout": 60 * 1000,
            "allowCredentials": [{"type": "public-key", "id": b64_encode(credential.id)}],
        }

        backend.save_challenge_for_user(email=email, challenge=challenge, type="authentication")
        return options

    # https://www.w3.org/TR/webauthn/#registering-a-new-credential
    def register(self, client_data_json: bytes, attestation_object: bytes, email: bytes) -> dict[str, bool]:
        "Store the credential public key and related metadata on the server using the associated storage backend"
        authenticator_attestation_response = cbor2.loads(attestation_object)
        email_address = email.decode()
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email_address):
            raise Exception("Invalid email address")
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = json.loads(client_data_json)
        assert client_data["type"] == "webauthn.create"
        print("client data", client_data)
        backend = self._require_storage_backend()
        expect_challenge = backend.get_challenge_for_user(email=email_address, type="registration")
        assert b64url_decode(client_data["challenge"]) == expect_challenge
        print("expect RP ID:", self.rp_id)
        if self.rp_id:
            assert "https://" + self.rp_id == client_data["origin"]
        # Verify that the value of C.origin matches the Relying Party's origin.
        # Verify that the RP ID hash in authData is indeed the SHA-256 hash of the RP ID expected by the RP.
        authenticator_data = AuthenticatorData(authenticator_attestation_response["authData"])
        assert authenticator_data.user_present
        # If user verification is required for this registration,
        # verify that the User Verified bit of the flags in authData is set.
        assert authenticator_attestation_response["fmt"] == "fido-u2f"
        att_stmt = FIDOU2FAttestationStatement(authenticator_attestation_response["attStmt"])
        attestation = att_stmt.validate(
            authenticator_data, rp_id_hash=authenticator_data.rp_id_hash, client_data_hash=client_data_hash
        )
        credential = attestation.credential
        # TODO: ascertain user identity here
        backend.save_credential_for_user(email=email_address, credential=credential)
        return {"registered": True}

    # https://www.w3.org/TR/webauthn/#verifying-assertion
    def verify(
        self,
        authenticator_data: bytes,
        client_data_json: bytes,
        signature: bytes,
        user_handle: bytes | None,
        raw_id: bytes,
        email: bytes,
    ) -> dict[str, bool]:
        "Ascertain the validity of credentials supplied by the client user agent via navigator.credentials.get()"
        email_address = email.decode()
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email_address):
            raise Exception("Invalid email address")
        client_data_hash = hashlib.sha256(client_data_json).digest()
        client_data = json.loads(client_data_json)
        assert client_data["type"] == "webauthn.get"
        backend = self._require_storage_backend()
        expect_challenge = backend.get_challenge_for_user(email=email_address, type="authentication")
        assert b64url_decode(client_data["challenge"]) == expect_challenge
        print("expect RP ID:", self.rp_id)
        if self.rp_id:
            assert "https://" + self.rp_id == client_data["origin"]
        # Verify that the value of C.origin matches the Relying Party's origin.
        # Verify that the RP ID hash in authData is indeed the SHA-256 hash of the RP ID expected by the RP.
        auth_data = AuthenticatorData(authenticator_data)
        assert auth_data.user_present
        credential = backend.get_credential_by_email(email_address)
        credential.verify(signature, auth_data.raw_auth_data + client_data_hash)
        # signature counter check
        return {"verified": True}
