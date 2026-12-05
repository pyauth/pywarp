import json
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography import x509

from pywarp import AttestationError, CertificateTrust, RelyingPartyManager, VerificationError
from test import MemoryBackend, registration_json


class TestNoneAttestation(unittest.TestCase):
    def test_registration_request_and_accepted_response(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures/webauthn-3.json").read_text())
        registration = fixtures["vectors"][0]["registration"]
        root = x509.load_der_x509_certificate(bytes.fromhex(fixtures["attestationRootCertificate"]))
        trust = {"packed": CertificateTrust((root,))}
        manager = partial(RelyingPartyManager, "W3C", rp_id="example.org")
        for configure, preference, accepted in (
            (manager, "none", True),
            (partial(manager, allow_none_attestation=True), "none", True),
            (partial(manager, attestation_trust=trust), "direct", False),
            (partial(manager, allow_self_attestation=True), "direct", False),
            (partial(manager, attestation_trust=trust, allow_none_attestation=True), "direct", True),
        ):
            with self.subTest(policy=configure.keywords):
                backend = MemoryBackend()
                rp = configure(credential_storage_backend=backend)
                email = "user@example.org"
                with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(registration["challenge"])):
                    options = rp.start_registration(email, session_id="session")
                self.assertEqual(options["attestation"], preference)
                credential_id = bytes.fromhex(fixtures["vectors"][0]["credentialId"])
                response = registration_json(
                    credential_id,
                    client_data=bytes.fromhex(registration["clientDataJSON"]),
                    attestation=bytes.fromhex(registration["attestationObject"]),
                )
                if accepted:
                    rp.finish_registration(response, expected_email=email, session_id="session")
                    self.assertEqual(backend.get_credential_ids_for_user(email), [credential_id])
                else:
                    with self.assertRaisesRegex(AttestationError, "None attestation is disabled"):
                        rp.finish_registration(response, expected_email=email, session_id="session")

    def test_none_requires_policy_and_empty_statement(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures/webauthn-3.json").read_text())
        registration = fixtures["vectors"][0]["registration"]
        for enabled, statement in [(False, {}), (True, {"sig": b"unexpected"})]:
            with self.subTest(enabled=enabled):
                rp = RelyingPartyManager(
                    "W3C",
                    rp_id="example.org",
                    credential_storage_backend=MemoryBackend(),
                    allow_none_attestation=enabled,
                )
                with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(registration["challenge"])):
                    rp.start_registration("user@example.org", session_id="session")
                obj = cbor2.loads(bytes.fromhex(registration["attestationObject"]))
                obj["attStmt"] = statement
                with self.assertRaises(VerificationError):
                    rp.finish_registration(
                        registration_json(
                            bytes.fromhex(fixtures["vectors"][0]["credentialId"]),
                            client_data=bytes.fromhex(registration["clientDataJSON"]),
                            attestation=cbor2.dumps(obj),
                        ),
                        expected_email="user@example.org",
                        session_id="session",
                    )
