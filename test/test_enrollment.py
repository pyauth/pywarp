import hashlib
import json
import struct
import unittest
from unittest.mock import patch

import cbor2
from pynamodb.exceptions import UpdateError, VerboseClientError

from pywarp import Credential, RelyingPartyManager
from pywarp.backends import DynamoBackend
from test import MemoryBackend


class TestAccountEnrollment(unittest.TestCase):
    def test_enrollment_uses_session_account_and_preserves_existing_credential(self) -> None:
        backend = MemoryBackend()
        owner = "owner@example.org"
        sessions = {"first-session": owner, "second-session": owner}
        rp = RelyingPartyManager(
            "Site", rp_id="example.org", credential_storage_backend=backend, enrollment_account_for_session=sessions.get
        )
        with self.assertRaises(ValueError):
            rp.get_registration_options(session_id="anonymous-session")
        self.assertFalse(backend.challenges)

        def start(session: str) -> bytes:
            options = rp.get_registration_options(session_id=session)
            return json.dumps(
                {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
            ).encode()

        first = start("first-session")
        second = start("second-session")
        auth_data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 1, 0)
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
        public_key = cbor2.dumps({1: 3, 3: -257, -1: b"n", -2: b"e"})
        original = Credential(b"original", public_key)
        with patch("pywarp.rp.FIDOU2FAttestationStatement") as verifier:
            verifier.return_value.validate.return_value.credential = original
            with self.assertRaises(ValueError):
                rp.register(first, attestation, session_id="second-session")
            sessions["first-session"] = "different@example.org"
            with self.assertRaises(ValueError):
                rp.register(first, attestation, session_id="first-session")
            self.assertFalse(backend.credentials)
            sessions["first-session"] = owner
            rp.register(first, attestation, session_id="first-session")
            verifier.return_value.validate.return_value.credential = Credential(b"second", public_key)
            with self.assertRaises(ValueError):
                rp.register(second, attestation, session_id="second-session")
        self.assertEqual(backend.credentials, {owner: original})

    def test_dynamodb_credential_writes_are_conditional(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        model = backend.UserModel
        credential = Credential(b"new-id", cbor2.dumps({1: 3, 3: -257, -1: b"n", -2: b"e"}))
        with patch.object(model, "update") as update:
            backend.add_credential_for_user("owner@example.org", credential)
            condition = update.call_args.kwargs["condition"]
            self.assertEqual(
                str(condition), str(model.credential_id.does_not_exist() & model.credential_public_key.does_not_exist())
            )
            backend.replace_credential_for_user("owner@example.org", credential, expected_credential_id=b"old-id")
            self.assertEqual(str(update.call_args.kwargs["condition"]), str(model.credential_id == b"old-id"))
            update.side_effect = UpdateError(
                cause=VerboseClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
            )
            with self.assertRaisesRegex(ValueError, "credential"):
                backend.add_credential_for_user("owner@example.org", credential)
            with self.assertRaisesRegex(ValueError, "credential"):
                backend.replace_credential_for_user("owner@example.org", credential, expected_credential_id=b"old-id")
            self.assertEqual(update.call_count, 4)
