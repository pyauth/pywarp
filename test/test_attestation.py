import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import CertificateTrust, FIDOU2FAttestationStatement, VerificationError


class TestAttestation(unittest.TestCase):
    def test_u2f_certificate_curve(self) -> None:
        for curve in (ec.SECP256R1(), ec.SECP384R1()):
            with self.subTest(curve=curve.name):
                key = ec.generate_private_key(curve)
                name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test authenticator")])
                now = datetime.now(timezone.utc)
                certificate = (
                    x509.CertificateBuilder()
                    .subject_name(name)
                    .issuer_name(name)
                    .public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now)
                    .not_valid_after(now + timedelta(days=1))
                    .sign(key, hashes.SHA256())
                )
                der = certificate.public_bytes(serialization.Encoding.DER)
                if isinstance(curve, ec.SECP256R1):
                    FIDOU2FAttestationStatement({"x5c": [der], "sig": b""}, trust=CertificateTrust((certificate,)))
                else:
                    with self.assertRaisesRegex(VerificationError, "P-256"):
                        FIDOU2FAttestationStatement({"x5c": [der], "sig": b""}, trust=CertificateTrust((certificate,)))
