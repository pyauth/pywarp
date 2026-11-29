#!/usr/bin/env python

import os
import sys
import unittest
from unittest.mock import patch

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pywarp import Credential, RelyingPartyManager  # noqa:E402
from pywarp.backends import CredentialStorageBackend, DynamoBackend  # noqa:E402
from pywarp.cose import Algorithms, EC2Params, KeyTypes, Params  # noqa:E402


class MemoryBackend(CredentialStorageBackend):
    def __init__(self) -> None:
        self.credentials: dict[str, Credential] = {}
        self.challenges: dict[tuple[str, str], bytes] = {}

    def get_credential_by_email(self, email: str) -> Credential:
        return self.credentials[email]

    def save_credential_for_user(self, email: str, credential: Credential) -> None:
        self.credentials[email] = credential

    def save_challenge_for_user(self, email: str, challenge: bytes, type: str) -> None:
        self.challenges[email, type] = challenge

    def get_challenge_for_user(self, email: str, type: str) -> bytes:
        return self.challenges[email, type]


class TestPyWARP(unittest.TestCase):
    def test_pywarp(self) -> None:
        rp = RelyingPartyManager(__name__, "example.com", credential_storage_backend=MemoryBackend())
        opts = rp.get_registration_options(email="x")
        self.assertIsNotNone(opts)

    def test_verify_ec_credential(self) -> None:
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
        credential = Credential(credential_id=b"id", credential_public_key=public_key)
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
