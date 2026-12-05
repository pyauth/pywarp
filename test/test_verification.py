import hashlib
import json
import struct
import unittest
from typing import Any, cast
from unittest.mock import Mock, patch

import cbor2
import jwt
import requests

from pywarp import (
    AttestationError,
    CertificateTrust,
    CertificateTrustError,
    ClientDataError,
    FIDOU2FAttestationStatement,
    MetadataVerificationError,
    RelyingPartyManager,
    VerificationError,
)
from pywarp.backends import AccountSnapshot, Challenge, CredentialStorageBackend
from pywarp.fido.metadata import FIDOMetadataClient
from pywarp.util import b64url_encode
from test import authentication_json, registration_json


class TestVerification(unittest.TestCase):
    def test_invalid_registration_data_has_a_specific_error(self) -> None:
        email = "user@example.com"
        backend = Mock(spec=CredentialStorageBackend)
        backend.get_challenge_account.return_value = AccountSnapshot(email, user_handle=b"handle")
        backend.get_or_create_user_handle.return_value = b"handle"
        manager = RelyingPartyManager("Example", rp_id="example.com", credential_storage_backend=backend)
        client_data = json.dumps({"type": "webauthn.create", "challenge": b64url_encode(bytes(32))}).encode()
        with self.assertRaises(ClientDataError) as invalid_json:
            manager.finish_registration(
                registration_json(b"id", client_data=b"", attestation=b""), expected_email=email, session_id="session"
            )
        self.assertIsInstance(invalid_json.exception.__cause__, json.JSONDecodeError)

        for label, encoded, cause in (
            ("truncated", b"", cbor2.CBORDecodeError),
            ("duplicate map key", bytes.fromhex("a2616101616102"), cbor2.CBORDecodeError),
            ("missing member", cbor2.dumps({}), KeyError),
        ):
            with self.subTest(label=label), self.assertRaises(AttestationError) as invalid_attestation:
                manager.finish_registration(
                    registration_json(b"id", client_data=client_data, attestation=encoded),
                    expected_email=email,
                    session_id="session",
                )
            self.assertIsInstance(invalid_attestation.exception.__cause__, cause)
        for encoded in (
            cbor2.dumps([]),
            cbor2.dumps({}) + cbor2.dumps({}),
            cbor2.dumps({"fmt": "none", "authData": "", "attStmt": {}}),
        ):
            with self.subTest(encoded=encoded), self.assertRaises(AttestationError):
                manager.finish_registration(
                    registration_json(b"id", client_data=client_data, attestation=encoded),
                    expected_email=email,
                    session_id="session",
                )
        backend.consume_challenge.assert_not_called()
        backend.add_credential_for_user.assert_not_called()

        backend.get_challenge_account.side_effect = OSError("database unavailable")
        with self.assertRaises(OSError) as outage:
            manager.finish_registration(
                registration_json(b"id", client_data=client_data, attestation=b""),
                expected_email=email,
                session_id="session",
            )
        self.assertIs(outage.exception, backend.get_challenge_account.side_effect)

    def test_certificate_and_metadata_errors_preserve_causes(self) -> None:
        with self.assertRaises(CertificateTrustError) as certificate:
            FIDOU2FAttestationStatement({"x5c": [b""], "sig": b""}, trust=CertificateTrust(()))
        self.assertIsInstance(certificate.exception.__cause__, ValueError)

        client = FIDOMetadataClient(CertificateTrust(()), check_signer_status=Mock())
        with patch("pywarp.fido.metadata.requests.get") as get:
            get.return_value.content = b""
            with self.assertRaises(MetadataVerificationError) as invalid_header:
                client.metadata_toc
            self.assertIsInstance(invalid_header.exception.__cause__, jwt.InvalidTokenError)
            get.side_effect = requests.Timeout()
            with self.assertRaises(requests.Timeout) as outage:
                client.metadata_toc
            self.assertIs(outage.exception, get.side_effect)

    def test_ceremony_checks(self) -> None:
        backend = Mock(spec=CredentialStorageBackend)
        rp_id = "example.com"
        manager = RelyingPartyManager("Example", rp_id=rp_id, credential_storage_backend=backend)
        challenge = bytes(range(32))

        def lookup(attempt: Challenge) -> AccountSnapshot:
            if attempt.value != challenge:
                raise VerificationError("Unknown challenge")
            return AccountSnapshot(
                "user@example.com", credential_ids=frozenset({b"id"}), user_handle=b"user@example.com"
            )

        backend.get_challenge_account.side_effect = lookup
        backend.get_or_create_user_handle.return_value = b"user@example.com"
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
                            attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
                            manager.finish_registration(
                                registration_json(b"id", client_data=client_data, attestation=attestation),
                                expected_email=email,
                                session_id="session",
                            )
                        else:
                            manager.finish_authentication(
                                authentication_json(b"id", client_data=client_data, auth_data=auth_data, signature=b""),
                                expected_email=email,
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
