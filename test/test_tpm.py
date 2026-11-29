import hashlib
import json
import struct
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ObjectIdentifier

from pywarp.authenticators import AuthenticatorData
from pywarp.exceptions import VerificationError
from pywarp.tpm import verify_tpm_attestation


def tpm2b(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


class TestTPMAttestation(unittest.TestCase):
    def setUp(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))
        registration = next(v["registration"] for v in fixtures["vectors"] if v["name"] == "16.13")
        attestation = cbor2.loads(bytes.fromhex(registration["attestationObject"]))
        self.statement: dict[str, object] = attestation["attStmt"]
        self.auth_data = AuthenticatorData(attestation["authData"])
        self.client_hash = hashlib.sha256(bytes.fromhex(registration["clientDataJSON"])).digest()

    def test_published_tpm_vector_and_native_signature(self) -> None:
        chain = verify_tpm_attestation(self.statement, auth_data=self.auth_data, client_data_hash=self.client_hash)
        self.assertEqual(len(chain), 1)
        raw_sig = self.statement["sig"]
        assert isinstance(raw_sig, bytes)
        r, s = decode_dss_signature(raw_sig)
        tpm_sig = struct.pack(">HH", 0x0018, 0x000B) + tpm2b(r.to_bytes(32, "big")) + tpm2b(s.to_bytes(32, "big"))
        self.assertEqual(
            verify_tpm_attestation(
                self.statement | {"sig": tpm_sig}, auth_data=self.auth_data, client_data_hash=self.client_hash
            ),
            chain,
        )
        for sig in (tpm_sig + b"\x00", tpm_sig[:3] + b"\x0c" + tpm_sig[4:]):
            with self.subTest(sig=sig), self.assertRaises(VerificationError):
                verify_tpm_attestation(
                    self.statement | {"sig": sig}, auth_data=self.auth_data, client_data_hash=self.client_hash
                )

    def test_tpm_structures_must_be_complete_and_bound_to_the_ceremony(self) -> None:
        with self.assertRaisesRegex(VerificationError, "extraData"):
            verify_tpm_attestation(self.statement, auth_data=self.auth_data, client_data_hash=bytes(32))
        for field in ("certInfo", "pubArea"):
            value = self.statement[field]
            assert isinstance(value, bytes)
            for broken in (value[:-1], value + b"\x00"):
                with self.subTest(field=field), self.assertRaises(VerificationError):
                    verify_tpm_attestation(
                        self.statement | {field: broken}, auth_data=self.auth_data, client_data_hash=self.client_hash
                    )

    def test_rsa_credential_and_attestation_key(self) -> None:
        credential_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = credential_private_key.public_key().public_numbers()
        n = numbers.n.to_bytes(256, "big")
        cose = cbor2.dumps({1: 3, 3: -257, -1: n, -2: b"\x01\x00\x01"})
        auth_data = AuthenticatorData(bytes(32) + b"\x41" + bytes(4 + 16) + tpm2b(b"rsa") + cose)
        # RSA signing key with a NULL symmetric scheme, RSASSA/SHA-256 and the TPM default exponent.
        public = struct.pack(">HHIHHHHHI", 1, 0xB, 0x40000, 0, 0x10, 0x14, 0xB, 2048, 0) + tpm2b(n)
        name = b"\x00\x0b" + hashlib.sha256(public).digest()
        extra = hashlib.sha256(auth_data.raw_auth_data + self.client_hash).digest()
        cert_info = (
            struct.pack(">IH", 0xFF544347, 0x8017) + tpm2b(b"") + tpm2b(extra) + bytes(25) + tpm2b(name) + tpm2b(b"")
        )
        aik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        attributes = x509.Name(
            [
                x509.NameAttribute(ObjectIdentifier("2.23.133.2.1"), "id:49424D00"),
                x509.NameAttribute(ObjectIdentifier("2.23.133.2.2"), "Test TPM"),
                x509.NameAttribute(ObjectIdentifier("2.23.133.2.3"), "id:00010002"),
            ]
        )
        builder = (
            x509.CertificateBuilder()
            .serial_number(1)
            .subject_name(x509.Name([]))
            .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test issuer")]))
            .public_key(aik.public_key())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DirectoryName(attributes)]), True)
            .add_extension(x509.BasicConstraints(False, None), True)
        )
        cert = builder.add_extension(x509.ExtendedKeyUsage([ObjectIdentifier("2.23.133.8.3")]), False).sign(
            aik, hashes.SHA256()
        )
        signature = aik.sign(cert_info, padding.PKCS1v15(), hashes.SHA256())
        statement: dict[str, object] = {
            "ver": "2.0",
            "alg": -257,
            "certInfo": cert_info,
            "pubArea": public,
            "sig": signature,
            "x5c": [cert.public_bytes(serialization.Encoding.DER)],
        }
        self.assertEqual(
            verify_tpm_attestation(statement, auth_data=auth_data, client_data_hash=self.client_hash), [cert]
        )
        statement["sig"] = struct.pack(">HH", 0x14, 0xB) + tpm2b(signature)
        self.assertEqual(
            verify_tpm_attestation(statement, auth_data=auth_data, client_data_hash=self.client_hash), [cert]
        )
        cert_missing_eku = builder.sign(aik, hashes.SHA256())
        statement["x5c"] = [cert_missing_eku.public_bytes(serialization.Encoding.DER)]
        with self.assertRaisesRegex(VerificationError, "certificate extension"):
            verify_tpm_attestation(statement, auth_data=auth_data, client_data_hash=self.client_hash)
