import hashlib
import json
import struct
import unittest
from unittest.mock import patch

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import CertificateTrust, Credential, RelyingPartyManager, VerificationError
from pywarp.util import b64url_encode
from test import MemoryBackend, make_ec_credential


class TestAccountEnrollment(unittest.TestCase):
    @patch("pywarp.rp._CREDENTIAL_ALGORITHMS", (-35,))
    def test_unoffered_credential_algorithm_is_rejected(self) -> None:
        backend = MemoryBackend()
        email = "owner@example.org"
        rp = RelyingPartyManager(
            "Site",
            rp_id="example.org",
            credential_storage_backend=backend,
            attestation_trust={"fido-u2f": CertificateTrust(())},
        )
        options = rp.get_registration_options(email, session_id="session")
        self.assertEqual(options["pubKeyCredParams"], [{"type": "public-key", "alg": -35}])
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
        key, _ = make_ec_credential(b"es256")
        with patch("pywarp.rp.FIDOU2FAttestationStatement") as statement:
            statement.return_value.validate.return_value.credential = key
            with self.assertRaisesRegex(VerificationError, "not offered"):
                rp.register(client_data, attestation_object=attestation, email=email, session_id="session")
        self.assertEqual(backend.get_credential_ids_for_user(email), [])

    def test_overlapping_enrollments_preserve_each_credential(self) -> None:
        backend = MemoryBackend()
        owner = "owner@example.org"
        rp = RelyingPartyManager(
            "Site",
            rp_id="example.org",
            credential_storage_backend=backend,
            attestation_trust={"fido-u2f": CertificateTrust(())},
        )

        def start(session: str) -> bytes:
            options = rp.get_registration_options(owner, session_id=session)
            return json.dumps(
                {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
            ).encode()

        first = start("first-session")
        second = start("second-session")
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 7)
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
        original, _ = make_ec_credential(b"original")
        additional, _ = make_ec_credential(b"second")
        with patch("pywarp.rp.FIDOU2FAttestationStatement") as verifier:
            verifier.return_value.validate.return_value.credential = original
            with self.assertRaises(VerificationError):
                rp.register(first, attestation_object=attestation, email=owner, session_id="second-session")
            with self.assertRaises(VerificationError):
                rp.register(
                    first, attestation_object=attestation, email="different@example.org", session_id="first-session"
                )
            self.assertFalse(backend.credentials)
            rp.register(first, attestation_object=attestation, email=owner, session_id="first-session")
            verifier.return_value.validate.return_value.credential = additional
            rp.register(second, attestation_object=attestation, email=owner, session_id="second-session")
            # Even a fresh enrollment attempt cannot overwrite an existing ID with a different key.
            verifier.return_value.validate.return_value.credential = Credential(
                b"original", credential_public_key=bytes(additional.public_key)
            )
            with self.assertRaises(VerificationError):
                rp.register(
                    start("first-session"),
                    attestation_object=attestation,
                    email=owner,
                    session_id="first-session",
                )
        self.assertIs(backend.get_credential_for_user(owner, credential_id=b"original"), original)
        self.assertIs(backend.get_credential_for_user(owner, credential_id=b"second"), additional)
        self.assertEqual(backend.sign_counts, {(owner, b"original"): 7, (owner, b"second"): 7})
        excluded = rp.get_registration_options(owner, session_id="first-session")["excludeCredentials"]
        assert isinstance(excluded, list)
        self.assertCountEqual(
            excluded, [{"type": "public-key", "id": b64url_encode(i)} for i in (b"original", b"second")]
        )

    def test_authentication_uses_the_selected_key_for_the_challenge_account(self) -> None:
        owner = "owner@example.org"
        backend = MemoryBackend()
        rp = RelyingPartyManager("Site", rp_id="example.org", credential_storage_backend=backend)
        owner_ids = [b"first-key", b"second-key"]
        first, first_key = make_ec_credential(owner_ids[0])
        second, second_key = make_ec_credential(owner_ids[1])
        other, other_key = make_ec_credential(b"other-key")
        backend.add_credential_for_user(owner, credential=first, sign_count=0)
        backend.add_credential_for_user(owner, credential=second, sign_count=0)
        backend.add_credential_for_user("other@example.org", credential=other, sign_count=0)
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        for selected_id, selected_key in zip(owner_ids, [first_key, second_key]):
            with self.subTest(selected_id=selected_id):
                options = rp.get_authentication_options(owner, session_id="session")
                allowed = options["allowCredentials"]
                assert isinstance(allowed, list)
                self.assertCountEqual(allowed, [{"type": "public-key", "id": b64url_encode(i)} for i in owner_ids])
                challenge = options["challenge"]
                client_data = json.dumps(
                    {"type": "webauthn.get", "origin": "https://example.org", "challenge": challenge}
                ).encode()
                signed_data = auth_data + hashlib.sha256(client_data).digest()
                other_signature = other_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
                with self.assertRaises(VerificationError):
                    rp.verify(
                        auth_data,
                        client_data_json=client_data,
                        signature=other_signature,
                        user_handle=None,
                        raw_id=b"other-key",
                        email=owner,
                        session_id="session",
                    )
                with self.assertRaises(InvalidSignature):
                    rp.verify(
                        auth_data,
                        client_data_json=client_data,
                        signature=other_signature,
                        user_handle=None,
                        raw_id=selected_id,
                        email=owner,
                        session_id="session",
                    )
                signature = selected_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
                result = rp.verify(
                    auth_data,
                    client_data_json=client_data,
                    signature=signature,
                    user_handle=None,
                    raw_id=selected_id,
                    email=owner,
                    session_id="session",
                )
                self.assertTrue(result["verified"])
