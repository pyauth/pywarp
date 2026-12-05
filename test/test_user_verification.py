import hashlib
import json
import struct
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import AuthenticatorDataError, RelyingPartyManager
from pywarp.backends import Challenge, ChallengeAccount, DynamoBackend
from pywarp.util import b64url_decode, b64url_encode
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json


class TestUserVerification(unittest.TestCase):
    email = "user@example.org"
    session = "server-session"
    credential_id = b"credential"
    rp_hash = hashlib.sha256(b"example.org").digest()

    def setUp(self) -> None:
        self.backend = MemoryBackend()
        self.rp = RelyingPartyManager("Example", rp_id="example.org", credential_storage_backend=self.backend)
        self.credential, self.private_key = make_ec_credential(self.credential_id)

    def test_registration_requires_both_up_and_uv(self) -> None:
        for required_at_issuance in (True, False):
            with self.subTest(required_at_issuance=required_at_issuance):
                options = self.rp.start_registration(
                    self.email, session_id=self.session, require_user_verification=required_at_issuance
                )
                selection = options["authenticatorSelection"]
                assert isinstance(selection, dict)
                self.assertEqual(
                    selection.get("userVerification", "preferred"), "required" if required_at_issuance else "preferred"
                )
                client = json.dumps(
                    {"type": "webauthn.create", "origin": "https://example.org", "challenge": options["challenge"]}
                ).encode()
                register = partial(
                    self.rp.finish_registration,
                    expected_email=self.email,
                    session_id=self.session,
                    require_user_verification=not required_at_issuance,
                )
                credential_id = self.credential_id + bytes([required_at_issuance])
                for flags, fmt, error in (
                    (0x04, "none", "requires user presence"),
                    (0x01, "none", "requires user verification"),
                    (0x05, "fido-u2f", "requires user verification"),
                    (0x05, "none", None),
                ):
                    auth_data = struct.pack(">32sBI16sH", self.rp_hash, 0x40 | flags, 0, bytes(16), len(credential_id))
                    attestation = cbor2.dumps(
                        {
                            "fmt": fmt,
                            "authData": auth_data + credential_id + bytes(self.credential.public_key),
                            "attStmt": {},
                        }
                    )
                    response = registration_json(credential_id, client_data=client, attestation=attestation)
                    if error:
                        with self.assertRaisesRegex(AuthenticatorDataError, error):
                            register(response)
                        self.assertNotIn(credential_id, self.backend.get_credential_ids_for_user(self.email))
                    else:
                        self.assertEqual(register(response)["credential_id"], b64url_encode(credential_id))
                        self.assertIn(credential_id, self.backend.get_credential_ids_for_user(self.email))

    def test_assertion_requires_both_signed_flags(self) -> None:
        self.backend.add_credential_for_user(self.email, credential=self.credential, sign_count=0)
        for required_at_issuance in (True, False):
            with self.subTest(required_at_issuance=required_at_issuance):
                options = self.rp.start_authentication(
                    self.email, session_id=self.session, require_user_verification=required_at_issuance
                )
                self.assertEqual(
                    options.get("userVerification", "preferred"), "required" if required_at_issuance else "preferred"
                )
                client = json.dumps(
                    {"type": "webauthn.get", "origin": "https://example.org", "challenge": options["challenge"]}
                ).encode()
                verify = partial(
                    self.rp.finish_authentication,
                    session_id=self.session,
                    require_user_verification=not required_at_issuance,
                )
                for flags, error in (
                    (0x04, "requires user presence"),
                    (0x01, "requires user verification"),
                    (0x05, None),
                ):
                    auth_data = struct.pack(">32sBI", self.rp_hash, flags, 0)
                    signature = self.private_key.sign(
                        auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
                    )
                    response = authentication_json(
                        self.credential_id, client_data=client, auth_data=auth_data, signature=signature
                    )
                    if error:
                        with self.assertRaisesRegex(AuthenticatorDataError, error):
                            verify(response)
                    else:
                        result = verify(response)
                        self.assertEqual(result["email"], self.email)
                        self.assertEqual(result["credential_id"], b64url_encode(self.credential_id))

    def test_manager_policy_applies_to_both_ceremonies(self) -> None:
        manager = RelyingPartyManager(
            "Passkeys", rp_id="example.org", credential_storage_backend=self.backend, require_user_verification=True
        )
        registration = manager.start_registration(self.email, session_id=self.session)
        selection = registration["authenticatorSelection"]
        assert isinstance(selection, dict)
        self.assertEqual(selection["userVerification"], "required")
        authentication = manager.start_authentication(self.email, session_id=self.session)
        self.assertEqual(authentication["userVerification"], "required")
        for _, snapshot, _ in self.backend.challenges.values():
            self.assertTrue(snapshot.require_user_verification)

    def test_filtering_credentials_preserves_the_account_policy(self) -> None:
        account = ChallengeAccount(self.email, credential_ids=frozenset({b"a", b"b"}), require_user_verification=True)
        with patch.object(self.backend, "get_authentication_account", return_value=account):
            options = self.rp.start_authentication(self.email, credential_ids=[b"a"], session_id=self.session)
        self.assertEqual(options["userVerification"], "required")
        challenge = Challenge.for_session(
            b64url_decode(options["challenge"]), session_id=self.session, purpose="authentication"
        )
        snapshot = self.backend.get_challenge_account(challenge)
        self.assertEqual(snapshot.credential_ids, {b"a"})
        self.assertTrue(snapshot.require_user_verification)

    def test_dynamodb_new_and_existing_challenges(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        challenge = Challenge.for_session(bytes(32), session_id=self.session, purpose="authentication")
        with patch.object(backend.ChallengeModel, "save", autospec=True) as save:
            backend.save_challenge(
                challenge,
                account=ChallengeAccount(self.email, require_user_verification=True),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
            )
        serialized = save.call_args.args[0].serialize()
        with patch.object(backend.ChallengeModel, "get", return_value=backend.ChallengeModel.from_raw_data(serialized)):
            self.assertTrue(backend.get_challenge_account(challenge).require_user_verification)
        del serialized["require_user_verification"]
        with patch.object(backend.ChallengeModel, "get", return_value=backend.ChallengeModel.from_raw_data(serialized)):
            self.assertFalse(backend.get_challenge_account(challenge).require_user_verification)
