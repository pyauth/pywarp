import json
import unittest
from pathlib import Path
from unittest.mock import patch

import cbor2

from pywarp import RelyingPartyManager, VerificationError
from test import MemoryBackend


class TestNoneAttestation(unittest.TestCase):
    def test_none_requires_policy_and_empty_statement(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures/webauthn-3.json").read_text())
        registration = fixtures["vectors"][0]["registration"]
        for enabled, statement in [(False, {}), (True, {"sig": b"unexpected"})]:
            with self.subTest(enabled=enabled):
                rp = RelyingPartyManager(
                    "W3C",
                    rp_id="example.org",
                    credential_storage_backend=MemoryBackend(),
                    allow_none_attestation=enabled,
                )
                with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(registration["challenge"])):
                    rp.get_registration_options("user@example.org", session_id="session")
                obj = cbor2.loads(bytes.fromhex(registration["attestationObject"]))
                obj["attStmt"] = statement
                with self.assertRaises(VerificationError):
                    rp.register(
                        bytes.fromhex(registration["clientDataJSON"]),
                        attestation_object=cbor2.dumps(obj),
                        email="user@example.org",
                        session_id="session",
                    )
