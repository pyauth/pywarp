import unittest

from attestation_fixtures import registration_fixture

from pywarp.attestation import verify_apple
from pywarp.exceptions import VerificationError


class TestAppleAttestation(unittest.TestCase):
    def test_apple_requires_the_nonce_credential_key_and_trust(self) -> None:
        statement, auth, digest, trust = registration_fixture("16.15")
        with self.assertRaisesRegex(VerificationError, "nonce"):
            verify_apple(statement, auth_data=auth, client_data_hash=bytes(32), trust=trust)
        _, other_auth, _, _ = registration_fixture("16.8")
        with self.assertRaisesRegex(VerificationError, "credential public key"):
            verify_apple(statement, auth_data=other_auth, client_data_hash=digest, trust=trust)
        with self.assertRaisesRegex(VerificationError, "untrusted"):
            verify_apple(statement, auth_data=auth, client_data_hash=digest, trust=None)
