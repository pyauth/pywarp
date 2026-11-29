import json
import unittest
from pathlib import Path

import cbor2

from pywarp import CertificateTrust, FIDOU2FAttestationStatement, VerificationError
from pywarp.authenticators import AuthenticatorData


class TestU2FCredential(unittest.TestCase):
    def test_u2f_rejects_other_credential_key_types_and_curves(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))
        statements = {
            v["name"]: cbor2.loads(bytes.fromhex(v["registration"]["attestationObject"])) for v in fixtures["vectors"]
        }
        verifier = FIDOU2FAttestationStatement(statements["16.16"]["attStmt"], trust=CertificateTrust(()))
        for section in ("16.8", "16.10", "16.11"):
            auth = AuthenticatorData(statements[section]["authData"])
            with self.subTest(section=section), self.assertRaisesRegex(VerificationError, "ES256"):
                verifier.validate(auth, rp_id_hash=auth.rp_id_hash, client_data_hash=bytes(32))
