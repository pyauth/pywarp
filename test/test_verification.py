import hashlib
import json
import struct
import unittest
from typing import Any, cast
from unittest.mock import Mock, patch

import cbor2

from pywarp import FIDOU2FAttestationStatement, RelyingPartyManager, VerificationError
from pywarp.backends import Challenge, CredentialStorageBackend
from pywarp.fido.metadata import FIDOMetadataClient
from pywarp.util import b64url_encode


class TestVerification(unittest.TestCase):
    def test_ceremony_checks(self) -> None:
        backend = Mock(spec=CredentialStorageBackend)
        rp_id = "example.com"
        manager = RelyingPartyManager(
            "Example",
            rp_id=rp_id,
            credential_storage_backend=backend,
            enrollment_account_for_session=lambda session: "user@example.com",
        )
        challenge = bytes(range(32))

        def lookup(attempt: Challenge) -> str:
            if attempt.value != challenge:
                raise VerificationError("Unknown challenge")
            return "user@example.com"

        backend.get_challenge_account.side_effect = lookup
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        email = b"user@example.com"
        for ceremony in ("webauthn.create", "webauthn.get"):
            for field, value in (
                ("type", "other"),
                ("challenge", b64url_encode(bytes(32))),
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
                            manager.register(client_data, attestation, session_id="session")
                        else:
                            manager.verify(auth_data, client_data, b"", None, b"id", email, session_id="session")
                    backend.add_credential_for_user.assert_not_called()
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

    def test_unknown_challenge_type(self) -> None:
        with self.assertRaises(VerificationError):
            Challenge.for_session(bytes(32), "session", cast(Any, "other"))
