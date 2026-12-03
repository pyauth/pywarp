import base64
import hashlib
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import Mock, patch

import cbor2
from pynamodb.exceptions import DeleteError, VerboseClientError

from pywarp import CertificateTrust, Credential, RelyingPartyManager, VerificationError
from pywarp.backends import Challenge, ChallengeAccount, DynamoBackend
from pywarp.cose import Algorithms
from pywarp.util import b64url_decode, b64url_encode
from test import MemoryBackend, authentication_json, registration_json


class TestChallenges(unittest.TestCase):
    email = "user@example.com"
    session = "server-session"
    auth_data = hashlib.sha256(b"example.com").digest() + b"\x01" + bytes(4)

    def setUp(self) -> None:
        self.backend = MemoryBackend()
        self.rp = RelyingPartyManager(
            "test",
            rp_id="example.com",
            credential_storage_backend=self.backend,
            attestation_trust={"fido-u2f": CertificateTrust(())},
        )
        self.credential = Mock(spec=Credential)
        self.credential.id = b"credential"
        self.credential.public_key = Mock(algorithm=-7)
        self.backend.add_credential_for_user(self.email, credential=self.credential, sign_count=0)

    def registration_challenge(self) -> bytes:
        options = self.rp.get_registration_options(self.email, session_id=self.session)
        challenge = options["challenge"]
        assert isinstance(challenge, str)
        return b64url_decode(challenge)

    def authentication_challenge(self) -> bytes:
        options = self.rp.get_authentication_options(self.email, session_id=self.session)
        return b64url_decode(options["challenge"])

    def finish_authentication(self, challenge: bytes, session: str, email: str) -> None:
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": b64url_encode(challenge), "origin": "https://example.com"}
        ).encode()
        self.rp.verify(
            authentication_json(
                self.credential.id, client_data=client_data, auth_data=self.auth_data, signature=b"signature"
            ),
            email=email,
            session_id=session,
        )

    def test_independent_attempts_with_session_account_and_purpose_binding(self) -> None:
        first = self.authentication_challenge()
        second = self.authentication_challenge()
        with self.assertRaises(VerificationError):
            self.finish_authentication(first, "different-session", self.email)
        with self.assertRaises(VerificationError):
            self.finish_authentication(first, self.session, "other@example.com")
        with self.assertRaises(VerificationError):
            self.finish_authentication(self.registration_challenge(), self.session, self.email)
        self.finish_authentication(first, self.session, self.email)
        self.finish_authentication(second, self.session, self.email)
        with self.assertRaises(VerificationError):
            self.finish_authentication(first, self.session, self.email)

    def test_expired_challenge(self) -> None:
        self.rp.challenge_lifetime = timedelta(0)
        with self.assertRaises(VerificationError):
            self.finish_authentication(self.authentication_challenge(), self.session, self.email)
        self.credential.verify.assert_not_called()

    def test_empty_session(self) -> None:
        with self.assertRaises(VerificationError):
            self.rp.get_registration_options(self.email, session_id="")
        self.assertFalse(self.backend.challenges)

    def test_concurrent_authentication_completes_once(self) -> None:
        challenge = self.authentication_challenge()
        both_validated = Barrier(2, timeout=5)
        self.credential.verify.side_effect = lambda signature, *, signed_data: both_validated.wait()
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(self.finish_authentication, challenge, self.session, self.email) for _ in range(2)]
        results = [attempt.exception() for attempt in attempts]
        self.assertEqual(results.count(None), 1)
        self.assertEqual(sum(isinstance(result, VerificationError) for result in results), 1)

    def test_registration_consumes_before_saving_credential(self) -> None:
        challenge = self.registration_challenge()
        client_data = json.dumps(
            {"type": "webauthn.create", "challenge": b64url_encode(challenge), "origin": "https://example.com"}
        ).encode()
        attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": self.auth_data, "attStmt": {}})
        both_validated = Barrier(2, timeout=5)

        def validate(*args: object, **kwargs: object) -> Mock:
            both_validated.wait()
            return Mock(credential=self.credential)

        with (
            patch("pywarp.rp.FIDOU2FAttestationStatement") as statement,
            patch.object(self.backend, "add_credential_for_user") as save,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            statement.return_value.validate.side_effect = validate
            attempts = [
                pool.submit(
                    self.rp.register,
                    registration_json(self.credential.id, client_data=client_data, attestation=attestation),
                    email=self.email,
                    session_id=self.session,
                )
                for _ in range(2)
            ]
        results = [attempt.exception() for attempt in attempts]
        self.assertEqual(results.count(None), 1)
        self.assertEqual(sum(isinstance(result, VerificationError) for result in results), 1)
        save.assert_called_once_with(email=self.email, credential=self.credential, sign_count=0)

    def test_dynamodb_atomic_conditions(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        challenge = Challenge.for_session(bytes(32), session_id=self.session, purpose="registration")
        expires = datetime.now(timezone.utc) + timedelta(minutes=1)
        with patch.object(backend.ChallengeModel, "save", autospec=True) as save:
            backend.save_challenge(challenge, account=ChallengeAccount(self.email), expires_at=expires)
        record = save.call_args.args[0]
        self.assertEqual(record.value, challenge.value)
        self.assertEqual(record.email, self.email)
        self.assertEqual(record.session_binding, challenge.session_binding)
        self.assertEqual(record.purpose, challenge.purpose)
        self.assertEqual(int(record.expires_at.timestamp()), int(expires.timestamp()))
        self.assertEqual(save.call_args.kwargs["condition"], backend.ChallengeModel.value.does_not_exist())

        with patch.object(backend.ChallengeModel, "delete", autospec=True) as delete:
            backend.consume_challenge(challenge, email=self.email)
        self.assertEqual(delete.call_args.args[0].value, challenge.value)
        names: dict[str, str] = {}
        expression = delete.call_args.kwargs["condition"].serialize(names, {})
        self.assertEqual(set(names), {"email", "purpose", "session_binding", "expires_at"})
        self.assertIn(names["expires_at"] + " >", expression)
        self.assertEqual(expression.count(" AND "), 3)

        conflict = DeleteError(
            cause=VerboseClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "DeleteItem")
        )
        with patch.object(backend.ChallengeModel, "delete", side_effect=conflict), self.assertRaises(VerificationError):
            backend.consume_challenge(challenge, email=self.email)

    def test_dynamodb_round_trips_registration_offers(self) -> None:
        with patch("pynamodb.models.Model.create_table"):
            backend = DynamoBackend()
        challenge = Challenge.for_session(bytes(32), session_id=self.session, purpose="registration")
        for algorithms in ((Algorithms.ES256, Algorithms.ML_DSA_44), (), None):
            with self.subTest(algorithms=algorithms):
                account = ChallengeAccount(self.email, offered_algorithms=algorithms)
                with patch.object(backend.ChallengeModel, "save", autospec=True) as save:
                    backend.save_challenge(
                        challenge, account=account, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1)
                    )
                item = save.call_args.args[0].serialize()
                if algorithms is None:
                    self.assertNotIn("offered_algorithms", item)
                else:
                    self.assertEqual(item["offered_algorithms"], {"L": [{"N": str(int(alg))} for alg in algorithms]})
                stored = backend.ChallengeModel.from_raw_data(item)
                with patch.object(backend.ChallengeModel, "get", return_value=stored):
                    self.assertEqual(backend.get_challenge_account(challenge), account)
