"""COSE signature verification examples from https://www.rfc-editor.org/rfc/rfc9964.html#appendix-A.2."""

import json
import unittest
from pathlib import Path

import cbor2
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pywarp import Credential, SignatureVerificationError


class TestMLDSAVectors(unittest.TestCase):
    def test_rfc9964_cose_signatures(self) -> None:
        path = Path(__file__).parent / "fixtures" / "rfc9964-ml-dsa.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))["vectors"]
        for name, alg, key_type in (
            ("ML-DSA-44", -48, mldsa.MLDSA44PublicKey),
            ("ML-DSA-65", -49, mldsa.MLDSA65PublicKey),
            ("ML-DSA-87", -50, mldsa.MLDSA87PublicKey),
        ):
            with self.subTest(algorithm=name):
                vector = vectors[name]
                raw_public_key = bytes.fromhex(vector["raw_public_key"])
                try:
                    key_type.from_public_bytes(raw_public_key)
                except UnsupportedAlgorithm:
                    self.skipTest(f"The cryptographic backend does not support {name}")
                # WebAuthn carries only the public parameters of the RFC's example keys.
                public_key = cbor2.dumps({1: 7, 3: alg, -1: raw_public_key}, canonical=True)
                credential = Credential(credential_public_key=public_key)
                signature = bytes.fromhex(vector["raw_signature"])
                message = bytes.fromhex(vector["raw_to_be_signed"])
                credential.verify(signature, signed_data=message)
                with self.assertRaises(SignatureVerificationError):
                    credential.verify(signature, signed_data=message + b"\x00")
