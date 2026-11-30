import unittest

from attestation_fixtures import registration_fixture

from pywarp import SignatureVerificationError
from pywarp.attestation import verify_packed
from pywarp.exceptions import VerificationError


class TestPackedAttestation(unittest.TestCase):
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
