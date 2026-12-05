#!/usr/bin/env python

import os
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from secrets import token_bytes
from threading import Lock

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pywarp import Credential, RelyingPartyManager, SignatureVerificationError, VerificationError  # noqa:E402
from pywarp.backends import Challenge, ChallengeAccount, CredentialStorageBackend  # noqa:E402
from pywarp.cose import Algorithms, EC2Params, KeyTypes, Params  # noqa:E402
from pywarp.util import b64url_encode  # noqa:E402


class MemoryBackend(CredentialStorageBackend):
    def __init__(self) -> None:
        self.credentials: dict[str, dict[bytes, Credential]] = {}
        self.user_handles: dict[str, bytes] = {}
        self.sign_counts: dict[tuple[str, bytes], int] = {}
        self.challenges: dict[bytes, tuple[Challenge, ChallengeAccount, datetime]] = {}
        self.lock = Lock()

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        with self.lock:
            return list(self.credentials.get(email, {}))

    def get_user_handle(self, email: str) -> bytes:
        with self.lock:
            if email not in self.user_handles:
                self.user_handles[email] = token_bytes(32)
            return self.user_handles[email]

    def get_credential_for_user(self, email: str, *, credential_id: bytes) -> Credential:
        with self.lock:
            try:
                return self.credentials[email][credential_id]
            except KeyError:
                raise VerificationError("Unknown credential for this account") from None

    def add_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        if not credential.id:
            raise VerificationError("The credential must have an ID")
        with self.lock:
            credentials = self.credentials.setdefault(email, {})
            if credential.id in credentials:
                raise VerificationError("Credential already enrolled")
            credentials[credential.id] = credential
            self.sign_counts[email, credential.id] = sign_count

    def replace_credential_for_user(
        self, email: str, *, credential: Credential, expected_credential_id: bytes, sign_count: int
    ) -> None:
        if not credential.id:
            raise VerificationError("The credential must have an ID")
        with self.lock:
            credentials = self.credentials.get(email, {})
            if expected_credential_id not in credentials or credential.id in credentials:
                raise VerificationError("Unknown existing credential or duplicate replacement")
            del credentials[expected_credential_id]
            credentials[credential.id] = credential
            del self.sign_counts[email, expected_credential_id]
            self.sign_counts[email, credential.id] = sign_count

    def save_challenge(
        self,
        challenge: Challenge,
        *,
        account: ChallengeAccount,
        expires_at: datetime,
        require_user_verification: bool = False,
    ) -> None:
        with self.lock:
            if challenge.value in self.challenges:
                raise VerificationError("Challenge already exists")
            if require_user_verification:
                account = replace(account, require_user_verification=True)
            self.challenges[challenge.value] = (challenge, account, expires_at)

    def _account_for(self, challenge: Challenge) -> ChallengeAccount:
        record = self.challenges.get(challenge.value)
        if record is None or record[0] != challenge or record[2] <= datetime.now(timezone.utc):
            raise VerificationError("Invalid or expired challenge")
        return record[1]

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        with self.lock:
            return self._account_for(challenge)

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        with self.lock:
            if self._account_for(challenge).email != email:
                raise VerificationError("Invalid challenge account")
            del self.challenges[challenge.value]

    def complete_assertion(self, challenge: Challenge, *, email: str, credential: Credential, sign_count: int) -> None:
        with self.lock:
            if self._account_for(challenge).email != email or challenge.purpose != "authentication":
                raise VerificationError("Invalid challenge account or purpose")
            if not credential.id or self.credentials[email].get(credential.id) is not credential:
                raise VerificationError("The credential changed")
            previous = self.sign_counts[email, credential.id]
            if (previous or sign_count) and sign_count <= previous:
                raise VerificationError("The signature counter did not advance")
            self.sign_counts[email, credential.id] = sign_count
            del self.challenges[challenge.value]


def registration_json(raw_id: bytes, *, client_data: bytes, attestation: bytes) -> dict[str, object]:
    return {
        "type": "public-key",
        "id": b64url_encode(raw_id),
        "rawId": b64url_encode(raw_id),
        "response": {"clientDataJSON": b64url_encode(client_data), "attestationObject": b64url_encode(attestation)},
        "clientExtensionResults": {},
    }


def authentication_json(
    raw_id: bytes, *, client_data: bytes, auth_data: bytes, signature: bytes, user_handle: bytes | None = None
) -> dict[str, object]:
    response = {
        "clientDataJSON": b64url_encode(client_data),
        "authenticatorData": b64url_encode(auth_data),
        "signature": b64url_encode(signature),
    }
    if user_handle is not None:
        response["userHandle"] = b64url_encode(user_handle)
    return {
        "type": "public-key",
        "id": b64url_encode(raw_id),
        "rawId": b64url_encode(raw_id),
        "response": response,
        "clientExtensionResults": {},
    }


def make_ec_credential(credential_id: bytes) -> tuple[Credential, ec.EllipticCurvePrivateKey]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()
    public_key = cbor2.dumps(
        {
            Params.KTY: KeyTypes.EC2,
            Params.ALG: Algorithms.ES256,
            EC2Params.Curve: 1,
            EC2Params.X: numbers.x.to_bytes(32, "big"),
            EC2Params.Y: numbers.y.to_bytes(32, "big"),
        }
    )
    return Credential(credential_id=credential_id, credential_public_key=public_key), private_key


class TestPyWARP(unittest.TestCase):
    def test_options_for_an_account_without_credentials(self) -> None:
        backend = MemoryBackend()
        email = "user@example.com"
        rp = RelyingPartyManager(__name__, rp_id="example.com", credential_storage_backend=backend)
        unknown = rp.get_authentication_options(email, session_id="session")
        self.assertNotIn(email, backend.user_handles)
        opts = rp.get_registration_options(email=email, session_id="session")
        self.assertEqual(opts["excludeCredentials"], [])
        self.assertEqual(opts["authenticatorSelection"], {"residentKey": "preferred"})
        self.assertNotIn("extensions", opts)
        unenrolled = rp.get_authentication_options(email, session_id="session")
        for challenge, account, _ in backend.challenges.values():
            if challenge.purpose == "authentication":
                self.assertEqual(account.email, email)
                self.assertFalse(account.credential_ids)
        for key_id in (b"first", b"second"):
            backend.add_credential_for_user(email, credential=make_ec_credential(key_id)[0], sign_count=0)
        enrolled = rp.get_authentication_options(email, session_id="session")
        responses = (unknown, unenrolled, enrolled)
        self.assertEqual(len({options["challenge"] for options in responses}), 3)
        for options in responses:
            self.assertEqual(
                {k: v for k, v in options.items() if k != "challenge"}, {"rpId": "example.com", "timeout": 60000}
            )

    def test_verify_ec_credential(self) -> None:
        credential, private_key = make_ec_credential(b"id")
        data = b"signed data"
        signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
        credential.verify(signature, signed_data=data)
        with self.assertRaises(SignatureVerificationError):
            credential.verify(signature, signed_data=b"other data")


if __name__ == "__main__":
    unittest.main()
