import hashlib
import json
import struct
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import Credential, RelyingPartyManager, VerificationError
from pywarp.util import b64url_encode
from test import MemoryBackend, make_ec_credential


class TestAccountEnrollment(unittest.TestCase):
    def test_credential_algorithm_must_have_been_offered_at_issuance(self) -> None:
        backend = MemoryBackend()
        email = "owner@example.org"
        issuing_rp = RelyingPartyManager("Site", "example.org", backend, credential_algorithms=[-35])
        options = issuing_rp.get_registration_options(email, session_id="session")
        self.assertEqual(options["pubKeyCredParams"], [{"type": "public-key", "alg": -35}])
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
        verifier = RelyingPartyManager("Site", "example.org", backend)
        key, _ = make_ec_credential(b"es256")
        with patch("pywarp.rp.FIDOU2FAttestationStatement") as statement:
            statement.return_value.validate.return_value.credential = key
            with self.assertRaisesRegex(VerificationError, "not offered"):
                verifier.register(client_data, attestation, email.encode(), session_id="session")
        self.assertEqual(backend.get_credential_ids_for_user(email), [])

    def test_concurrent_enrollment_has_one_owner(self) -> None:
        backend = MemoryBackend()
        key, _ = make_ec_credential(b"shared")
        start = Barrier(2)

        def enroll(account: str) -> bool:
            start.wait(timeout=5)
            try:
                backend.add_credential_for_user(account, key)
            except VerificationError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertCountEqual(workers.map(enroll, ("a", "b")), [True, False])
        self.assertEqual(sum(len(keys) for keys in backend.credentials.values()), 1)

    def test_credential_ownership_is_unique_across_accounts_and_rotation(self) -> None:
        backend = MemoryBackend()
        first, _ = make_ec_credential(b"first")
        second, _ = make_ec_credential(b"second")
        replacement, _ = make_ec_credential(b"replacement")
        backend.add_credential_for_user("a", first)
        backend.add_credential_for_user("b", second)
        with self.assertRaises(VerificationError):
            backend.add_credential_for_user("b", first)
        with self.assertRaises(VerificationError):
            backend.replace_credential_for_user("b", first, expected_credential_id=b"second")
        self.assertIs(backend.get_credential_for_user("b", b"second"), second)
        backend.replace_credential_for_user("a", replacement, expected_credential_id=b"first")
        backend.add_credential_for_user("b", first)

    def test_overlapping_enrollments_preserve_each_credential(self) -> None:
        backend = MemoryBackend()
        owner = "owner@example.org"
        rp = RelyingPartyManager("Site", rp_id="example.org", credential_storage_backend=backend)

        def start(session: str) -> bytes:
            options = rp.get_registration_options(owner, session_id=session)
            return json.dumps(
                {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
            ).encode()

        first = start("first-session")
        second = start("second-session")
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
        original, _ = make_ec_credential(b"original")
        additional, _ = make_ec_credential(b"second")
        with patch("pywarp.rp.FIDOU2FAttestationStatement") as verifier:
            verifier.return_value.validate.return_value.credential = original
            with self.assertRaises(VerificationError):
                rp.register(first, attestation, owner.encode(), session_id="second-session")
            with self.assertRaises(VerificationError):
                rp.register(first, attestation, b"different@example.org", session_id="first-session")
            self.assertFalse(backend.credentials)
            rp.register(first, attestation, owner.encode(), session_id="first-session")
            verifier.return_value.validate.return_value.credential = additional
            rp.register(second, attestation, email=owner.encode(), session_id="second-session")
            # Even a fresh enrollment attempt cannot overwrite an existing ID with a different key.
            verifier.return_value.validate.return_value.credential = Credential(
                b"original", bytes(additional.public_key)
            )
            with self.assertRaises(VerificationError):
                rp.register(start("first-session"), attestation, owner.encode(), session_id="first-session")
        self.assertIs(backend.get_credential_for_user(owner, b"original"), original)
        self.assertIs(backend.get_credential_for_user(owner, b"second"), additional)
        excluded = rp.get_registration_options(owner, session_id="first-session")["excludeCredentials"]
        assert isinstance(excluded, list)
        self.assertCountEqual(
            excluded, [{"type": "public-key", "id": b64url_encode(i)} for i in (b"original", b"second")]
        )

    def test_authentication_uses_the_selected_key_for_the_challenge_account(self) -> None:
        owner = "owner@example.org"
        backend = MemoryBackend()
        rp = RelyingPartyManager("Site", "example.org", backend)
        owner_ids = [b"first-key", b"second-key"]
        first, first_key = make_ec_credential(owner_ids[0])
        second, second_key = make_ec_credential(owner_ids[1])
        other, other_key = make_ec_credential(b"other-key")
        backend.add_credential_for_user(owner, first)
        backend.add_credential_for_user(owner, second)
        backend.add_credential_for_user("other@example.org", other)
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        for selected_id, selected_key in zip(owner_ids, [first_key, second_key]):
            with self.subTest(selected_id=selected_id):
                options = rp.get_authentication_options(owner, session_id="session")
                allowed = options["allowCredentials"]
                assert isinstance(allowed, list)
                self.assertCountEqual(allowed, [{"type": "public-key", "id": b64url_encode(i)} for i in owner_ids])
                challenge = options["challenge"]
                assert isinstance(challenge, bytes)
                client_data = json.dumps(
                    {"type": "webauthn.get", "origin": "https://example.org", "challenge": b64url_encode(challenge)}
                ).encode()
                signed_data = auth_data + hashlib.sha256(client_data).digest()
                other_signature = other_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
                with self.assertRaises(VerificationError):
                    rp.verify(
                        auth_data,
                        client_data,
                        other_signature,
                        None,
                        b"other-key",
                        owner.encode(),
                        session_id="session",
                    )
                with self.assertRaises(InvalidSignature):
                    rp.verify(
                        auth_data, client_data, other_signature, None, selected_id, owner.encode(), session_id="session"
                    )
                signature = selected_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
                result = rp.verify(
                    auth_data, client_data, signature, None, selected_id, owner.encode(), session_id="session"
                )
                self.assertTrue(result["verified"])
