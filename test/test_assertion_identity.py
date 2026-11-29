import base64
import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import RelyingPartyManager, VerificationError
from pywarp.backends import Challenge, ChallengeAccount, DynamoBackend
from pywarp.util import b64url_encode
from test import MemoryBackend, make_ec_credential


class TestAssertionIdentity(unittest.TestCase):
    account = "user@example.com"
    session = "server-session"
    rp_id = "example.com"
    credential_id = b"\xfb\xff"
    auth_data = hashlib.sha256(rp_id.encode()).digest() + b"\x01" + bytes(4)

    def setUp(self) -> None:
        self.backend = MemoryBackend()
        self.rp = RelyingPartyManager(
            "Example", self.rp_id, self.backend, enrollment_account_for_session={self.session: self.account}.get
        )
        credential, self.private_key = make_ec_credential(self.credential_id)
        self.backend.credentials[self.account] = credential

    def issue(self) -> bytes:
        options = self.rp.get_authentication_options(self.account, session_id=self.session)
        challenge = options["challenge"]
        assert isinstance(challenge, bytes)
        return json.dumps(
            {"type": "webauthn.get", "origin": "https://" + self.rp_id, "challenge": b64url_encode(challenge)}
        ).encode()

    def test_verified_identity_with_optional_user_handle(self) -> None:
        for handle in (None, b"account-handle"):
            with (
                self.subTest(handle=handle),
                patch.object(self.backend, "get_user_handle", return_value=b"account-handle"),
            ):
                registration = self.rp.get_registration_options(session_id=self.session)
                user = registration["user"]
                assert isinstance(user, dict)
                self.assertEqual(base64.b64decode(user["id"]), b"account-handle")
                client_data = self.issue()
                signature = self.private_key.sign(
                    self.auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
                )
                result = self.rp.verify(
                    self.auth_data, client_data, signature, handle, self.credential_id, session_id=self.session
                )
                self.assertEqual(
                    json.loads(json.dumps(result)),
                    {"verified": True, "account_id": self.account, "credential_id": "-_8"},
                )

    def test_wrong_credential_handle_or_account(self) -> None:
        client_data = self.issue()
        for raw_id, handle, email in (
            (b"", None, None),
            (b"unknown", None, None),
            (self.credential_id, b"another handle", None),
            (self.credential_id, None, b"another@example.com"),
        ):
            with self.subTest(raw_id=raw_id, handle=handle, email=email), self.assertRaises(VerificationError):
                self.rp.verify(self.auth_data, client_data, b"", handle, raw_id, email, session_id=self.session)
        with self.assertRaises(InvalidSignature):
            self.rp.verify(
                self.auth_data,
                client_data,
                b"",
                self.account.encode(),
                self.credential_id,
                self.account.encode(),
                session_id=self.session,
            )

    def test_credential_replaced_since_issuance(self) -> None:
        client_data = self.issue()
        replacement, _ = make_ec_credential(b"replacement")
        self.backend.credentials[self.account] = replacement
        for raw_id in (self.credential_id, b"replacement"):
            with self.subTest(raw_id=raw_id), self.assertRaises(VerificationError):
                self.rp.verify(self.auth_data, client_data, b"", None, raw_id, session_id=self.session)

    def test_user_handle_changed_since_issuance(self) -> None:
        client_data = self.issue()
        with (
            patch.object(self.backend, "get_user_handle", return_value=b"new handle"),
            self.assertRaises(VerificationError),
        ):
            self.rp.verify(self.auth_data, client_data, b"", b"new handle", self.credential_id, session_id=self.session)

    def test_enrollment_detects_changed_user_handle(self) -> None:
        options = self.rp.get_registration_options(session_id=self.session)
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": "https://" + self.rp_id, "challenge": options["challenge"]}
        ).encode()
        with (
            patch.object(self.backend, "get_user_handle", return_value=b"new handle"),
            self.assertRaises(VerificationError),
        ):
            self.rp.register(client_data, cbor2.dumps({}), session_id=self.session)

    def test_dynamodb_preserves_issued_credential(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        challenge = Challenge.for_session(bytes(32), self.session, "authentication")
        account = ChallengeAccount(self.account, self.credential_id, b"opaque handle")
        with patch.object(backend.ChallengeModel, "save", autospec=True) as save:
            backend.save_challenge(
                challenge, account=account, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1)
            )
        saved = save.call_args.args[0]
        stored = backend.ChallengeModel.from_raw_data(saved.serialize())
        with patch.object(backend.ChallengeModel, "get", return_value=stored):
            self.assertEqual(backend.get_challenge_account(challenge), account)
        credential = self.backend.credentials[self.account]
        user = backend.UserModel(
            self.account, credential_id=credential.id, credential_public_key=bytes(credential.public_key)
        )
        with patch.object(backend.UserModel, "get", return_value=user) as get:
            self.assertEqual(backend.get_credential_by_email(self.account).id, self.credential_id)
            get.assert_called_once_with(self.account, consistent_read=True)
