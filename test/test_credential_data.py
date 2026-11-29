import struct
import unittest

import cbor2

from pywarp.authenticators import AuthenticatorData
from pywarp.credentials import CredentialPublicKey
from pywarp.exceptions import VerificationError
from test import make_ec_credential


class TestAttestedCredentialData(unittest.TestCase):
    header = struct.pack(">32sBI", bytes(32), 0xC1, 3)
    aaguid = bytes(range(16))

    def test_key_boundary_precedes_extension_outputs(self) -> None:
        credential_id = b"k" * 1023
        credential, _ = make_ec_credential(credential_id)
        key = bytes(credential.public_key)
        raw = self.header + struct.pack(">16sH", self.aaguid, len(credential_id))
        raw += credential_id + key + cbor2.dumps({"example": True})
        parsed = AuthenticatorData(raw)
        self.assertEqual(parsed.raw_auth_data, raw)
        self.assertEqual(parsed.aaguid, self.aaguid)
        self.assertIsNotNone(parsed.credential)
        assert parsed.credential is not None
        self.assertEqual(parsed.credential.id, credential_id)
        self.assertEqual(bytes(parsed.credential.public_key), key)

    def test_credential_id_length_and_extension_structure(self) -> None:
        for length in (0, 1024):
            with self.subTest(length=length), self.assertRaisesRegex(VerificationError, "1023"):
                AuthenticatorData(self.header + struct.pack(">16sH", self.aaguid, length))
        credential, _ = make_ec_credential(b"k")
        prefix = self.header + struct.pack(">16sH", self.aaguid, 1) + b"k" + bytes(credential.public_key)
        for suffix in (b"", cbor2.dumps([]), cbor2.dumps({}) + b"extra"):
            with self.subTest(suffix=suffix), self.assertRaises(VerificationError):
                AuthenticatorData(prefix + suffix)

    def test_ec_algorithm_controls_curve_and_accepted_key_parameters(self) -> None:
        credential, _ = make_ec_credential(b"first")
        cose = cbor2.loads(bytes(credential.public_key))
        for invalid in (cose | {3: -35}, cose | {-3: True}, cose | {-4: b"private"}, cose | {2: b"key-id"}):
            with self.subTest(labels=invalid.keys()), self.assertRaises(VerificationError):
                CredentialPublicKey(cbor2.dumps(invalid))
