import hashlib
import json
import struct
import unittest
from unittest.mock import patch

import cbor2
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pywarp import Credential, CredentialError, RelyingPartyManager, SignatureVerificationError
from pywarp.cose import _supported_credential_algorithms
from test import MemoryBackend, authentication_json, registration_json


class TestMLDSA(unittest.TestCase):
    def test_registration_and_assertion(self) -> None:
        email, session = "user@example.org", "session"
        rp_hash = hashlib.sha256(b"example.org").digest()
        credential_id = b"passkey"
        for alg, key_type in (
            (-48, mldsa.MLDSA44PrivateKey),
            (-49, mldsa.MLDSA65PrivateKey),
            (-50, mldsa.MLDSA87PrivateKey),
        ):
            for fmt in ("none", "packed"):
                with self.subTest(alg=alg, fmt=fmt):
                    try:
                        key = key_type.generate()
                    except UnsupportedAlgorithm:
                        self.skipTest(f"The cryptographic backend does not support COSE algorithm {alg}")
                    backend = MemoryBackend()
                    rp = RelyingPartyManager(
                        "Example",
                        rp_id="example.org",
                        credential_storage_backend=backend,
                        allow_self_attestation=fmt == "packed",
                    )
                    creation = rp.start_registration(email, session_id=session)
                    params = creation["pubKeyCredParams"]
                    assert isinstance(params, list)
                    self.assertIn({"type": "public-key", "alg": alg}, params)
                    cose = cbor2.dumps({1: 7, 3: alg, -1: key.public_key().public_bytes_raw()}, canonical=True)
                    attested = struct.pack(">32sBI16sH", rp_hash, 0xC1, 0, bytes(16), len(credential_id))
                    attested += credential_id + cose + cbor2.dumps({"example": True})
                    client_data = json.dumps(
                        {"type": "webauthn.create", "origin": "https://example.org", "challenge": creation["challenge"]}
                    ).encode()
                    statement = (
                        {"alg": alg, "sig": key.sign(attested + hashlib.sha256(client_data).digest())}
                        if fmt == "packed"
                        else {}
                    )
                    attestation = cbor2.dumps({"fmt": fmt, "authData": attested, "attStmt": statement})
                    registration = registration_json(credential_id, client_data=client_data, attestation=attestation)
                    identity = rp.finish_registration(registration, expected_email=email, session_id=session)
                    user = creation["user"]
                    assert isinstance(user, dict)
                    self.assertEqual(
                        identity,
                        {
                            "email": email,
                            "user_handle": user["id"],
                            "credential_id": registration["rawId"],
                            "public_key_algorithm": alg,
                        },
                    )
                    stored = backend.get_credential_for_user(email, credential_id=credential_id)
                    self.assertEqual(bytes(stored.public_key), cose)

                    request = rp.start_authentication(email, session_id=session)
                    client_data = json.dumps(
                        {"type": "webauthn.get", "origin": "https://example.org", "challenge": request["challenge"]}
                    ).encode()
                    auth_data = struct.pack(">32sBI", rp_hash, 1, 1)
                    signed = auth_data + hashlib.sha256(client_data).digest()
                    signature = key.sign(signed)
                    for invalid in (
                        key.sign(signed, context=b"webauthn"),
                        key.sign(hashlib.sha256(signed).digest()),
                        signature[:-1],
                    ):
                        with self.assertRaises(SignatureVerificationError):
                            rp.finish_authentication(
                                authentication_json(
                                    credential_id, client_data=client_data, auth_data=auth_data, signature=invalid
                                ),
                                session_id=session,
                            )
                    response = authentication_json(
                        credential_id, client_data=client_data, auth_data=auth_data, signature=signature
                    )
                    self.assertEqual(rp.finish_authentication(response, session_id=session), identity)

    def test_invalid_akp_parameters(self) -> None:
        cose = {1: 7, 3: -48, -1: bytes(1312)}
        for label, invalid in (
            ("missing public key", {1: 7, 3: -48}),
            ("private seed", cose | {-2: bytes(32)}),
            ("optional key id", cose | {2: b"id"}),
            ("text public key", cose | {-1: "public key"}),
            ("short key", cose | {-1: bytes(1311)}),
            ("long key", cose | {-1: bytes(1313)}),
            ("other ML-DSA parameter set", cose | {3: -49}),
            ("unknown AKP algorithm", cose | {3: -9999}),
            ("classical algorithm", cose | {3: -7}),
            ("OKP key type", cose | {1: 1}),
        ):
            with self.subTest(label=label), self.assertRaises(CredentialError):
                Credential(credential_public_key=cbor2.dumps(invalid))

    def test_unavailable_ml_dsa_variant(self) -> None:
        available = _supported_credential_algorithms()
        with patch.object(mldsa.MLDSA65PublicKey, "from_public_bytes", side_effect=UnsupportedAlgorithm("unavailable")):
            self.assertEqual(_supported_credential_algorithms(), tuple(alg for alg in available if alg != -49))
            with self.assertRaises(CredentialError) as error:
                Credential(credential_public_key=cbor2.dumps({1: 7, 3: -49, -1: bytes(1952)}))
            self.assertIsInstance(error.exception.__cause__, UnsupportedAlgorithm)
