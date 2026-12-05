import struct
import unittest
from io import BytesIO
from unittest.mock import patch

import cbor2

from pywarp import AttestationError, AuthenticatorDataError, Credential, CredentialError
from pywarp._cbor import MAX_COSE_KEY_BYTES, MAX_EXTENSION_BYTES, MAX_FIELD_BYTES
from pywarp.authenticators import AuthenticatorData
from pywarp.rp import _credential_bytes, _decode_attestation
from pywarp.util import b64url_encode
from test import make_ec_credential


class TestCBORLimits(unittest.TestCase):
    assertion_header = struct.pack(">32sBI", bytes(32), 0x81, 0)

    def test_all_decoder_entry_points_reject_tags(self) -> None:
        key, _ = make_ec_credential(b"id")
        cose = cbor2.loads(bytes(key.public_key))
        attestation = {"fmt": "none", "authData": b"", "attStmt": {}}
        for tag in (28, 29, 35, 256, 55799, 60000):
            with self.subTest(tag=tag):
                with self.assertRaises(AttestationError):
                    _decode_attestation(cbor2.dumps(attestation | {"other": cbor2.CBORTag(tag, 0)}))
                with self.assertRaises(CredentialError):
                    Credential(credential_public_key=cbor2.dumps(cbor2.CBORTag(tag, cose)))
                with self.assertRaises(AuthenticatorDataError):
                    AuthenticatorData(self.assertion_header + cbor2.dumps({"test": cbor2.CBORTag(tag, 0)}))

    def test_attestation_map_keys_and_byte_budget(self) -> None:
        attestation = {"fmt": "none", "authData": b"", "attStmt": {}}
        with self.assertRaises(AttestationError):
            _decode_attestation(cbor2.dumps(attestation | {"other": {1: 2}}))
        with self.assertRaises(AttestationError):
            _decode_attestation(cbor2.dumps(attestation | {"authData": bytes(MAX_FIELD_BYTES)}))

    def test_extension_depth_size_and_integer_labels(self) -> None:
        def parse(extension: object) -> AuthenticatorData:
            return AuthenticatorData(self.assertion_header + cbor2.dumps({"test": extension}))

        parse([{1: [True]}])
        with self.assertRaises(AuthenticatorDataError):
            parse([{1: [[True]]}])
        with self.assertRaises(AuthenticatorDataError):
            parse(bytes(MAX_EXTENSION_BYTES))

    def test_key_budget_is_independent_of_following_extension(self) -> None:
        key, _ = make_ec_credential(b"id")
        encoded = bytes(key.public_key)
        extension = cbor2.dumps({"test": bytes(MAX_COSE_KEY_BYTES)})
        stream = BytesIO(encoded + extension)
        self.assertEqual(bytes(Credential(credential_public_key=stream).public_key), encoded)
        self.assertEqual(stream.read(), extension)
        with self.assertRaises(CredentialError):
            Credential(credential_public_key=encoded + extension)
        with self.assertRaises(CredentialError):
            Credential(credential_public_key=cbor2.dumps({1: bytes(MAX_COSE_KEY_BYTES)}))

    def test_field_limit_precedes_base64_decoding(self) -> None:
        at_limit = b64url_encode(bytes(MAX_FIELD_BYTES))
        self.assertEqual(
            len(_credential_bytes({"authenticatorData": at_limit}, member="authenticatorData")), MAX_FIELD_BYTES
        )
        with patch("pywarp.rp.b64url_decode") as decode, self.assertRaises(CredentialError):
            _credential_bytes({"authenticatorData": at_limit + "A"}, member="authenticatorData")
        decode.assert_not_called()
