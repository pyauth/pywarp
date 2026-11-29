import hashlib
import json
import struct
import unittest
from typing import Any, cast
from unittest.mock import Mock, patch

import cbor2

from pywarp import CertificateTrust, FIDOU2FAttestationStatement, RelyingPartyManager, VerificationError
from pywarp.backends import Challenge, ChallengeAccount, CredentialStorageBackend
from pywarp.fido.metadata import FIDOMetadataClient
from pywarp.util import b64url_encode


class TestVerification(unittest.TestCase):
    def test_ceremony_checks(self) -> None:
        backend = Mock(spec=CredentialStorageBackend)
        rp_id = "example.com"
        manager = RelyingPartyManager("Example", rp_id=rp_id, credential_storage_backend=backend)
        challenge = bytes(range(32))

        def lookup(attempt: Challenge) -> ChallengeAccount:
            if attempt.value != challenge:
                raise VerificationError("Unknown challenge")
            return ChallengeAccount(
                "user@example.com", credential_ids=frozenset({b"id"}), user_handle=b"user@example.com"
            )

        backend.get_challenge_account.side_effect = lookup
        backend.get_user_handle.return_value = b"user@example.com"
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        email = "user@example.com"
        for ceremony in ("webauthn.create", "webauthn.get"):
            for field, value, error in (
                ("type", "other", "Expected a"),
                ("challenge", b64url_encode(bytes(32)), "Unknown challenge"),
                ("challenge", 123, "Missing or invalid ceremony challenge"),
                ("origin", "https://another.example", "Unexpected WebAuthn origin"),
                ("user_present", False, "requires user presence"),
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
                    with self.assertRaisesRegex(VerificationError, error):
                        if ceremony == "webauthn.create":
                            attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data})
                            manager.register(
                                client_data, attestation_object=attestation, email=email, session_id="session"
                            )
                        else:
                            manager.verify(
                                auth_data,
                                client_data_json=client_data,
                                signature=b"",
                                user_handle=None,
                                raw_id=b"id",
                                email=email,
                                session_id="session",
                            )
                    backend.add_credential_for_user.assert_not_called()
                    backend.get_credential_for_user.assert_not_called()

    def test_u2f_certificate_count(self) -> None:
        for certificates in ([], [b"one", b"two"]):
            with self.subTest(count=len(certificates)), self.assertRaises(VerificationError):
                FIDOU2FAttestationStatement({"x5c": certificates, "sig": b""}, trust=CertificateTrust(()))

    def test_metadata_algorithm(self) -> None:
        with (
            patch("pywarp.fido.metadata.requests.get"),
            patch("pywarp.fido.metadata.jwt.get_unverified_header", return_value={"alg": "unsupported"}),
            self.assertRaises(VerificationError),
        ):
            FIDOMetadataClient(CertificateTrust(()), check_signer_status=Mock()).metadata_toc

    def test_unknown_challenge_type(self) -> None:
        with self.assertRaises(VerificationError):
            Challenge.for_session(bytes(32), session_id="session", purpose=cast(Any, "other"))
