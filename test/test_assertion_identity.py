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

from pywarp import (
    CredentialIdentity,
    PRFInputs,
    PRFValues,
    RelyingPartyManager,
    SignatureVerificationError,
    VerificationError,
)
from pywarp.backends import AccountSnapshot, Challenge, DynamoBackend
from pywarp.util import b64url_decode, b64url_encode
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json


class TestAssertionIdentity(unittest.TestCase):
    account = "user@example.com"
    session = "server-session"
    rp_id = "example.com"
    credential_id = b"\xfb\xff"
    auth_data = hashlib.sha256(rp_id.encode()).digest() + b"\x01" + bytes(4)

    def setUp(self) -> None:
        self.backend = MemoryBackend()
        self.rp = RelyingPartyManager("Example", rp_id=self.rp_id, credential_storage_backend=self.backend)
        credential, self.private_key = make_ec_credential(self.credential_id)
        self.backend.add_credential_for_user(self.account, credential=credential, sign_count=0)

    def issue(self) -> bytes:
        options = self.rp.start_authentication(self.account, session_id=self.session)
        challenge = json.loads(json.dumps(options))["challenge"]
        self.assertNotIn("allowCredentials", options)
        return json.dumps({"type": "webauthn.get", "origin": "https://" + self.rp_id, "challenge": challenge}).encode()

    def test_suggested_credentials_do_not_disclose_membership(self) -> None:
        sibling, sibling_key = make_ec_credential(b"sibling")
        self.backend.add_credential_for_user(self.account, credential=sibling, sign_count=0)
        requested = [self.credential_id, b"another key"]
        expected = [{"type": "public-key", "id": b64url_encode(key)} for key in requested]
        for by_prf in (False, True):
            with self.subTest(by_prf=by_prf):
                prf = PRFInputs(eval_by_credential=dict.fromkeys(requested, PRFValues(b"example"))) if by_prf else None
                for email in (self.account, "missing@example.com"):
                    options = self.rp.start_authentication(
                        email, session_id=self.session, credential_ids=None if by_prf else requested, prf=prf
                    )
                    self.assertEqual(options["allowCredentials"], expected)
                    if prf:
                        self.assertEqual(options["extensions"], {"prf": prf.as_json(allowed_ids=requested)})
                    data = json.dumps(
                        {"type": "webauthn.get", "origin": "https://" + self.rp_id, "challenge": options["challenge"]}
                    ).encode()
                    with self.assertRaisesRegex(VerificationError, "issued challenge"):
                        self.authenticate(data, b"sibling", sibling_key)
                    if email == self.account:
                        self.assertEqual(
                            self.authenticate(data, self.credential_id, self.private_key)["email"], self.account
                        )
                    else:
                        with self.assertRaisesRegex(VerificationError, "issued challenge"):
                            self.authenticate(data, self.credential_id, self.private_key)

    def test_empty_credential_ids_do_not_issue_a_challenge(self) -> None:
        per_credential = PRFInputs(eval_by_credential={self.credential_id: PRFValues(b"example")})
        with patch.object(self.backend, "get_authentication_account") as lookup:
            for prf in (None, per_credential):
                with self.subTest(prf=prf), self.assertRaisesRegex(ValueError, "credential_ids"):
                    self.rp.start_authentication(self.account, session_id=self.session, credential_ids=[], prf=prf)
            lookup.assert_not_called()
        self.assertFalse(self.backend.challenges)

    def test_unknown_email_attempt_cannot_authenticate_after_enrollment(self) -> None:
        email = "new@example.com"
        options = self.rp.start_authentication(email, session_id=self.session)
        self.assertNotIn("allowCredentials", options)
        data = json.dumps(
            {"type": "webauthn.get", "origin": "https://" + self.rp_id, "challenge": options["challenge"]}
        ).encode()
        credential, private_key = make_ec_credential(b"new")
        self.backend.add_credential_for_user(email, credential=credential, sign_count=0)
        with self.assertRaisesRegex(VerificationError, "issued challenge"):
            self.authenticate(data, b"new", private_key)

    def authenticate(
        self,
        client_data: bytes,
        credential_id: bytes,
        private_key: ec.EllipticCurvePrivateKey,
        handle: bytes | None = None,
    ) -> CredentialIdentity:
        signature = private_key.sign(self.auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return self.rp.finish_authentication(
            authentication_json(
                credential_id,
                client_data=client_data,
                auth_data=self.auth_data,
                signature=signature,
                user_handle=handle,
            ),
            session_id=self.session,
        )

    def test_verified_identity_with_optional_user_handle(self) -> None:
        for handle in (None, b"account-handle"):
            with (
                self.subTest(handle=handle),
                patch.object(self.backend, "get_or_create_user_handle", return_value=b"account-handle"),
            ):
                registration = self.rp.start_registration(self.account, session_id=self.session)
                user = registration["user"]
                assert isinstance(user, dict)
                self.assertEqual(b64url_decode(user["id"]), b"account-handle")
                client_data = self.issue()
                result = self.authenticate(client_data, self.credential_id, self.private_key, handle)
                self.assertEqual(
                    json.loads(json.dumps(result)),
                    {
                        "email": self.account,
                        "user_handle": user["id"],
                        "credential_id": "-_8",
                        "public_key_algorithm": -7,
                    },
                )

    def test_expected_email_binds_assertion_to_the_intended_account(self) -> None:
        client_data = self.issue()
        signature = self.private_key.sign(
            self.auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        credential = authentication_json(
            self.credential_id, client_data=client_data, auth_data=self.auth_data, signature=signature
        )
        with self.assertRaises(VerificationError):
            self.rp.finish_authentication(credential, expected_email="another@example.com", session_id=self.session)
        result = self.rp.finish_authentication(credential, expected_email=self.account, session_id=self.session)
        self.assertEqual(result["email"], self.account)
        self.assertEqual(result["credential_id"], b64url_encode(self.credential_id))

    def test_wrong_credential_or_user_handle(self) -> None:
        client_data = self.issue()
        for raw_id, handle in (
            (b"", None),
            (b"unknown", None),
            (self.credential_id, b"another handle"),
        ):
            with self.subTest(raw_id=raw_id, handle=handle), self.assertRaises(VerificationError):
                self.rp.finish_authentication(
                    authentication_json(
                        raw_id, client_data=client_data, auth_data=self.auth_data, signature=b"", user_handle=handle
                    ),
                    session_id=self.session,
                )
        with self.assertRaises(SignatureVerificationError):
            self.rp.finish_authentication(
                authentication_json(
                    self.credential_id,
                    client_data=client_data,
                    auth_data=self.auth_data,
                    signature=b"",
                    user_handle=self.backend.get_or_create_user_handle(self.account),
                ),
                expected_email=self.account,
                session_id=self.session,
            )

    def test_browser_credential_json(self) -> None:
        client_data = self.issue()
        signature = self.private_key.sign(
            self.auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        response: dict[str, object] = {
            "clientDataJSON": b64url_encode(client_data),
            "authenticatorData": b64url_encode(self.auth_data),
            "signature": b64url_encode(signature),
            "userHandle": None,
        }
        credential: dict[str, object] = {
            "type": "public-key",
            "id": "-_8",
            "rawId": "-_8",
            "response": response,
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
        }
        for key, value in (("type", "other"), ("id", "AA"), ("rawId", "-_8="), ("response", [])):
            with self.subTest(member=key), self.assertRaises(VerificationError):
                self.rp.finish_authentication({**credential, key: value}, session_id=self.session)
        for member in ("clientDataJSON", "authenticatorData", "signature"):
            with self.subTest(missing=member), self.assertRaises(VerificationError):
                fields = response.copy()
                del fields[member]
                self.rp.finish_authentication({**credential, "response": fields}, session_id=self.session)
        result = self.rp.finish_authentication(json.loads(json.dumps(credential)), session_id=self.session)
        self.assertEqual(result["email"], self.account)

    def test_new_handles_are_stable_opaque_and_bounded(self) -> None:
        handle = self.backend.get_or_create_user_handle(self.account)
        self.assertEqual(handle, self.backend.get_or_create_user_handle(self.account))
        self.assertNotEqual(handle, self.account.encode())
        self.assertNotEqual(handle, self.backend.get_or_create_user_handle("other@example.com"))
        for invalid in (b"", b"x" * 65, self.account.encode()):
            with (
                self.subTest(invalid=invalid),
                patch.object(self.backend, "get_or_create_user_handle", return_value=invalid),
                self.assertRaises(VerificationError),
            ):
                self.rp.start_registration(self.account, session_id=self.session)

    def test_counter_is_checked_only_after_signature_verification(self) -> None:
        for counter in (0, 0, 3, 5):
            self.auth_data = self.auth_data[:-4] + counter.to_bytes(4, "big")
            result = self.authenticate(self.issue(), self.credential_id, self.private_key)
            self.assertEqual(result["credential_id"], b64url_encode(self.credential_id))
        for counter in (0, 4, 5):
            self.auth_data = self.auth_data[:-4] + counter.to_bytes(4, "big")
            with self.subTest(counter=counter), self.assertRaisesRegex(VerificationError, "counter"):
                self.authenticate(self.issue(), self.credential_id, self.private_key)
        self.auth_data = self.auth_data[:-4] + (9).to_bytes(4, "big")
        with self.assertRaises(SignatureVerificationError) as rejected:
            self.rp.finish_authentication(
                authentication_json(
                    self.credential_id, client_data=self.issue(), auth_data=self.auth_data, signature=b""
                ),
                session_id=self.session,
            )
        self.assertIsInstance(rejected.exception.__cause__, InvalidSignature)
        self.assertEqual(self.backend.sign_counts[self.account, self.credential_id], 5)

    def test_either_issued_credential_can_authenticate(self) -> None:
        sibling, sibling_key = make_ec_credential(b"sibling")
        self.backend.add_credential_for_user(self.account, credential=sibling, sign_count=0)
        for raw_id, key in ((self.credential_id, self.private_key), (b"sibling", sibling_key)):
            with self.subTest(raw_id=raw_id):
                result = self.authenticate(self.issue(), raw_id, key)
                self.assertEqual(result["credential_id"], b64url_encode(raw_id).rstrip("="))

    def test_client_data_uses_utf8_and_signs_the_original_bytes(self) -> None:
        import codecs

        data = self.issue()
        for encoding in ("utf-16", "utf-32"):
            with self.subTest(encoding=encoding), self.assertRaises(VerificationError):
                self.authenticate(data.decode().encode(encoding), self.credential_id, self.private_key)
        self.assertEqual(
            self.authenticate(codecs.BOM_UTF8 + data, self.credential_id, self.private_key)["email"], self.account
        )

    def test_challenge_uses_unpadded_base64url(self) -> None:
        raw = b"\xfb\xff" + bytes(30)
        with patch("pywarp.rp.secrets.token_bytes", return_value=raw):
            data = self.issue()
        fields = json.loads(data)
        self.assertEqual(fields["challenge"], base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
        fields["challenge"] += "="
        with self.assertRaisesRegex(VerificationError, "challenge encoding"):
            self.authenticate(json.dumps(fields).encode(), self.credential_id, self.private_key)
        self.assertEqual(self.authenticate(data, self.credential_id, self.private_key)["email"], self.account)

    def test_sibling_remains_usable_after_credential_replacement(self) -> None:
        sibling, sibling_key = make_ec_credential(b"sibling")
        self.backend.add_credential_for_user(self.account, credential=sibling, sign_count=0)
        client_data = self.issue()
        replacement, _ = make_ec_credential(b"replacement")
        self.backend.replace_credential_for_user(
            self.account, credential=replacement, expected_credential_id=self.credential_id, sign_count=0
        )
        for raw_id in (self.credential_id, b"replacement"):
            with self.subTest(raw_id=raw_id), self.assertRaises(VerificationError):
                self.rp.finish_authentication(
                    authentication_json(raw_id, client_data=client_data, auth_data=self.auth_data, signature=b""),
                    session_id=self.session,
                )
        result = self.authenticate(client_data, b"sibling", sibling_key)
        self.assertEqual(result["email"], self.account)

    def test_reject_credentials_outside_the_issued_account_snapshot(self) -> None:
        foreign, _ = make_ec_credential(b"foreign")
        self.backend.add_credential_for_user("other@example.com", credential=foreign, sign_count=0)
        client_data = self.issue()
        added_later, _ = make_ec_credential(b"added later")
        self.backend.add_credential_for_user(self.account, credential=added_later, sign_count=0)
        for raw_id in (b"foreign", b"added later"):
            with self.subTest(raw_id=raw_id), self.assertRaisesRegex(VerificationError, "issued challenge"):
                self.rp.finish_authentication(
                    authentication_json(raw_id, client_data=client_data, auth_data=self.auth_data, signature=b""),
                    session_id=self.session,
                )

    def test_user_handle_changed_since_issuance(self) -> None:
        client_data = self.issue()
        with (
            patch.object(self.backend, "get_or_create_user_handle", return_value=b"new handle"),
            self.assertRaises(VerificationError),
        ):
            self.rp.finish_authentication(
                authentication_json(
                    self.credential_id,
                    client_data=client_data,
                    auth_data=self.auth_data,
                    signature=b"",
                    user_handle=b"new handle",
                ),
                session_id=self.session,
            )

    def test_enrollment_detects_changed_user_handle(self) -> None:
        options = self.rp.start_registration(self.account, session_id=self.session)
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": "https://" + self.rp_id, "challenge": options["challenge"]}
        ).encode()
        with (
            patch.object(self.backend, "get_or_create_user_handle", return_value=b"new handle"),
            self.assertRaises(VerificationError),
        ):
            self.rp.finish_registration(
                registration_json(b"id", client_data=client_data, attestation=cbor2.dumps({})),
                expected_email=self.account,
                session_id=self.session,
            )

    def test_dynamodb_preserves_issued_credentials(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        for ids in (frozenset(), frozenset({self.credential_id, b"other"})):
            with self.subTest(ids=ids):
                challenge = Challenge.for_session(
                    bytes(32), session_id=self.session, purpose="authentication" if ids else "registration"
                )
                account = AccountSnapshot(self.account, credential_ids=ids, user_handle=b"opaque handle")
                with patch.object(backend.ChallengeModel, "save", autospec=True) as save:
                    backend.save_challenge(
                        challenge, account=account, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1)
                    )
                serialized = save.call_args.args[0].serialize()
                if ids:
                    self.assertEqual(set(serialized["credential_ids"]["BS"]), ids)
                else:
                    self.assertNotIn("credential_ids", serialized)
                stored = backend.ChallengeModel.from_raw_data(serialized)
                with patch.object(backend.ChallengeModel, "get", return_value=stored):
                    self.assertEqual(backend.get_challenge_account(challenge), account)
