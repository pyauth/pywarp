import hashlib
import json
import struct
import unittest
from unittest.mock import Mock, patch

import cbor2

from pywarp import FIDOU2FAttestationStatement, RelyingPartyManager, VerificationError
from pywarp.backends import CredentialStorageBackend, DynamoBackend
from pywarp.fido.metadata import FIDOMetadataClient
from pywarp.util import b64url_encode


class TestVerification(unittest.TestCase):
    def test_ceremony_checks(self) -> None:
        backend = Mock(spec=CredentialStorageBackend)
        rp_id = "example.com"
        manager = RelyingPartyManager("Example", rp_id=rp_id, credential_storage_backend=backend)
        challenge = bytes(range(32))
        backend.get_challenge_for_user.return_value = challenge
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        email = b"user@example.com"
        for ceremony in ("webauthn.create", "webauthn.get"):
            for field, value in (
                ("type", "other"),
                ("challenge", b64url_encode(b"other")),
                ("challenge", 123),
                ("origin", "https://another.example"),
                ("user_present", False),
            ):
                with self.subTest(ceremony=ceremony, field=field, value=value):
                    fields: dict[str, object] = {
                        "type": ceremony,
                        "challenge": b64url_encode(challenge),
                        "origin": "https://" + rp_id,
                    }
                    if field != "user_present":
                        fields[field] = value
                    auth_data = struct.pack(">32sBI", rp_hash, int(field != "user_present"), 0)
                    client_data = json.dumps(fields).encode()
                    with self.assertRaises(VerificationError):
                        if ceremony == "webauthn.create":
                            attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data})
                            manager.register(client_data, attestation, email)
                        else:
                            manager.verify(auth_data, client_data, b"", None, b"id", email)
                    backend.save_credential_for_user.assert_not_called()
                    backend.get_credential_by_email.assert_not_called()

    def test_u2f_certificate_count(self) -> None:
        for certificates in ([], [b"one", b"two"]):
            with self.subTest(count=len(certificates)), self.assertRaises(VerificationError):
                FIDOU2FAttestationStatement({"x5c": certificates, "sig": b""})

    def test_metadata_algorithm(self) -> None:
        with (
            patch("pywarp.fido.metadata.requests.get"),
            patch("pywarp.fido.metadata.jwt.get_unverified_header", return_value={"alg": "unsupported"}),
            self.assertRaises(VerificationError),
        ):
            FIDOMetadataClient().metadata_toc

    def test_dynamo_challenge_type(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        with patch.object(backend.UserModel, "get") as read, patch.object(backend, "upsert") as write:
            with self.assertRaises(VerificationError):
                backend.get_challenge_for_user("user@example.com", "other")
            with self.assertRaises(VerificationError):
                backend.save_challenge_for_user("user@example.com", b"value", "other")
            read.assert_not_called()
            write.assert_not_called()
