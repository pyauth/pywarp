import unittest

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, padding, rsa

from pywarp import Credential, CredentialError, SignatureVerificationError, VerificationError
from test import make_ec_credential


class TestCredentialAlgorithms(unittest.TestCase):
    def test_ec_key_parameters(self) -> None:
        credential, _ = make_ec_credential(b"first")
        cose = cbor2.loads(bytes(credential.public_key))
        for invalid in (cose | {3: -35}, cose | {-3: True}, cose | {-4: b"private"}, cose | {2: b"key-id"}):
            with self.subTest(labels=invalid.keys()), self.assertRaises(VerificationError):
                Credential(b"id", credential_public_key=cbor2.dumps(invalid))

    def test_rsa_signature(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = key.public_key().public_numbers()
        encoded = cbor2.dumps({1: 3, 3: -257, -1: numbers.n.to_bytes(256, "big"), -2: numbers.e.to_bytes(3, "big")})
        credential = Credential(b"id", credential_public_key=encoded)
        data = b"assertion data"
        signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        credential.verify(signature, signed_data=data)
        with self.assertRaises(SignatureVerificationError):
            credential.verify(signature, signed_data=b"other data")

    def test_rs256_rejects_an_undersized_modulus(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        numbers = key.public_key().public_numbers()
        for width in (128, 256):
            with self.subTest(encoded_bytes=width):
                encoded = cbor2.dumps({1: 3, 3: -257, -1: numbers.n.to_bytes(width, "big"), -2: b"\x01\x00\x01"})
                with self.assertRaisesRegex(CredentialError, "2048 bits"):
                    Credential(b"id", credential_public_key=encoded)

    def test_rs256_parameter_size_limits(self) -> None:
        for n_size, e_size in ((2049, 3), (256, 33)):
            with self.subTest(n_size=n_size, e_size=e_size):
                encoded = cbor2.dumps({1: 3, 3: -257, -1: bytes(n_size), -2: bytes(e_size)})
                with self.assertRaisesRegex(CredentialError, "exceeds the supported size"):
                    Credential(credential_public_key=encoded)

    def test_edwards_signatures(self) -> None:
        data = b"assertion data"
        for algorithm, curve, key in (
            (-8, 6, ed25519.Ed25519PrivateKey.generate()),
            (-53, 7, ed448.Ed448PrivateKey.generate()),
        ):
            with self.subTest(algorithm=algorithm):
                encoded = cbor2.dumps({1: 1, 3: algorithm, -1: curve, -2: key.public_key().public_bytes_raw()})
                credential = Credential(b"id", credential_public_key=encoded)
                signature = key.sign(data)
                credential.verify(signature, signed_data=data)
                with self.assertRaises(SignatureVerificationError):
                    credential.verify(signature, signed_data=b"other data")
