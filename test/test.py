#!/usr/bin/env python

import os
import sys
import unittest
from datetime import datetime, timezone
from threading import Lock
from unittest.mock import patch

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pywarp import Credential, RelyingPartyManager, VerificationError  # noqa:E402
from pywarp.backends import Challenge, ChallengeAccount, CredentialStorageBackend, DynamoBackend  # noqa:E402
from pywarp.cose import Algorithms, EC2Params, KeyTypes, Params  # noqa:E402


class MemoryBackend(CredentialStorageBackend):
    def __init__(self) -> None:
        self.credentials: dict[str, Credential] = {}
        self.challenges: dict[bytes, tuple[Challenge, ChallengeAccount, datetime]] = {}
        self.lock = Lock()

    def get_credential_by_email(self, email: str) -> Credential:
        return self.credentials[email]

    def add_credential_for_user(self, email: str, credential: Credential) -> None:
        with self.lock:
            if email in self.credentials:
                raise ValueError("Account already has a credential")
            self.credentials[email] = credential

    def save_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        with self.lock:
            if challenge.value in self.challenges:
                raise VerificationError("Challenge already exists")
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
    def test_pywarp(self) -> None:
        rp = RelyingPartyManager(
            __name__,
            "example.com",
            credential_storage_backend=MemoryBackend(),
            enrollment_account_for_session=lambda session: "x@example.com",
        )
        opts = rp.get_registration_options(session_id="session")
        self.assertIsNotNone(opts)

    def test_verify_ec_credential(self) -> None:
        credential, private_key = make_ec_credential(b"id")
        data = b"signed data"
        signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
        credential.verify(signature, data)
        with self.assertRaises(InvalidSignature):
            credential.verify(signature, b"other data")

    def test_existing_dynamodb_binary_attributes(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        # DynamoDB items written by PynamoDB before 6.0 store base64-encoded bytes.
        item = {
            "email": {"S": "user@example.com"},
            "registration_challenge": {"B": b"AAE="},
            "authentication_challenge": {"B": b"AgM="},
            "credential_id": {"B": b"BAU="},
            "credential_public_key": {"B": b"Bgc="},
        }
        user = backend.UserModel.from_raw_data(item)
        self.assertEqual(user.registration_challenge, b"\x00\x01")
        self.assertEqual(user.authentication_challenge, b"\x02\x03")
        self.assertEqual(user.credential_id, b"\x04\x05")
        self.assertEqual(user.credential_public_key, b"\x06\x07")
        self.assertEqual(user.serialize(), item)


if __name__ == "__main__":
    unittest.main()
