import unittest
from datetime import datetime, timedelta, timezone

from attestation_fixtures import registration_fixture
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from pywarp import CertificateTrust, SignatureVerificationError
from pywarp.attestation import certificate_path, verify_packed
from pywarp.exceptions import AttestationError, VerificationError


class TestPackedAttestation(unittest.TestCase):
    def test_ml_dsa_certificate_attests_classical_credential(self) -> None:
        statement, auth, digest, _ = registration_fixture("16.7")
        subject = certificate_path(statement)[0].subject
        issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ML-DSA attestation root")])
        try:
            root_key = mldsa.MLDSA87PrivateKey.generate()
        except UnsupportedAlgorithm:
            self.skipTest("The cryptographic backend does not support ML-DSA-87 certificate signing")
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .issuer_name(issuer)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
        )
        root = (
            builder.subject_name(issuer)
            .serial_number(x509.random_serial_number())
            .public_key(root_key.public_key())
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
            .sign(root_key, None)
        )
        trust = CertificateTrust((root,))
        for algorithm, key_type in (
            (-48, mldsa.MLDSA44PrivateKey),
            (-49, mldsa.MLDSA65PrivateKey),
            (-50, mldsa.MLDSA87PrivateKey),
        ):
            with self.subTest(algorithm=algorithm):
                try:
                    key = key_type.generate()
                except UnsupportedAlgorithm:
                    self.skipTest(f"The cryptographic backend does not support algorithm {algorithm}")
                leaf = (
                    builder.subject_name(subject)
                    .serial_number(x509.random_serial_number())
                    .public_key(key.public_key())
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False)
                    .sign(root_key, None)
                )
                packed: dict[str, object] = {
                    "alg": algorithm,
                    "sig": key.sign(auth.raw_auth_data + digest),
                    "x5c": [leaf.public_bytes(serialization.Encoding.DER)],
                }
                self.assertIs(
                    verify_packed(packed, auth_data=auth, client_data_hash=digest, allow_self=False, trust=trust),
                    auth.credential,
                )
                with self.assertRaises(SignatureVerificationError):
                    verify_packed(packed, auth_data=auth, client_data_hash=bytes(32), allow_self=False, trust=trust)
                packed["alg"] = -49 if algorithm == -48 else -48
                with self.assertRaises(AttestationError):
                    verify_packed(packed, auth_data=auth, client_data_hash=digest, allow_self=False, trust=trust)

    def test_packed_self_attestation_requires_permission_and_signing_key(self) -> None:
        statement, auth, digest, trust = registration_fixture("16.3")
        with self.assertRaisesRegex(VerificationError, "self attestation"):
            verify_packed(statement, auth_data=auth, client_data_hash=digest, allow_self=False, trust=trust)
        with self.assertRaisesRegex(VerificationError, "self attestation"):
            verify_packed(
                statement | {"alg": -35}, auth_data=auth, client_data_hash=digest, allow_self=True, trust=trust
            )
        with self.assertRaises(SignatureVerificationError):
            verify_packed(statement, auth_data=auth, client_data_hash=bytes(32), allow_self=True, trust=trust)

    def test_packed_certificate_profile_signature_and_trust(self) -> None:
        statement, auth, digest, trust = registration_fixture("16.7")
        with self.assertRaisesRegex(VerificationError, "untrusted"):
            verify_packed(statement, auth_data=auth, client_data_hash=digest, allow_self=True, trust=None)
        with self.assertRaises(SignatureVerificationError):
            verify_packed(statement, auth_data=auth, client_data_hash=bytes(32), allow_self=False, trust=trust)
        tpm_statement, _, _, _ = registration_fixture("16.13")
        with self.assertRaisesRegex(VerificationError, "subject"):
            verify_packed(
                statement | {"x5c": tpm_statement["x5c"]},
                auth_data=auth,
                client_data_hash=digest,
                allow_self=False,
                trust=trust,
            )
