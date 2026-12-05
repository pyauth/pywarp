import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier

from backend_contract import CeremonyBackendContract
from sqlalchemy import create_engine, func, select

from pywarp import ChallengeError, CredentialError
from pywarp.backends import Challenge, ChallengeAccount
from pywarp.sqlalchemy import Account, PendingChallenge, SQLAlchemyBackend, StoredCredential
from test import make_ec_credential


class TestSQLAlchemyBackend(CeremonyBackendContract, unittest.TestCase):
    backend: SQLAlchemyBackend
    email = "owner@example.org"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = create_engine(f"sqlite:///{Path(directory.name) / 'data.sqlite'}")
        self.addCleanup(self.engine.dispose)
        self.backend = SQLAlchemyBackend(self.engine)
        self.backend.metadata.create_all(self.engine)

    def test_accounts_and_rotation(self) -> None:
        self.assertEqual(self.backend.get_authentication_account(self.email), ChallengeAccount(self.email))
        with self.engine.connect() as connection:
            self.assertEqual(connection.scalar(select(func.count()).select_from(Account)), 0)
        with ThreadPoolExecutor(4) as pool:
            handles = set(pool.map(self.backend.get_user_handle, [self.email] * 8))
        self.assertEqual(len(handles), 1)
        first, _ = make_ec_credential(b"first")
        self.backend.add_credential_for_user(self.email, credential=first, sign_count=3)
        sibling, _ = make_ec_credential(b"sibling")
        self.backend.add_credential_for_user(self.email, credential=sibling, sign_count=4)
        with self.assertRaises(CredentialError):
            self.backend.add_credential_for_user(self.email, credential=first, sign_count=0)
        with self.assertRaises(CredentialError):
            self.backend.replace_credential_for_user(
                self.email, expected_credential_id=b"first", credential=sibling, sign_count=0
            )
        replacement, _ = make_ec_credential(b"replacement")
        self.backend.replace_credential_for_user(
            self.email, expected_credential_id=b"first", credential=replacement, sign_count=0
        )
        self.assertEqual(
            self.backend.get_authentication_account(self.email),
            ChallengeAccount(
                self.email, user_handle=handles.pop(), credential_ids=frozenset({b"sibling", b"replacement"})
            ),
        )
        self.assertEqual(
            bytes(self.backend.get_credential_for_user(self.email, credential_id=b"sibling").public_key),
            bytes(sibling.public_key),
        )
        with self.assertRaises(CredentialError):
            self.backend.get_credential_for_user("other@example.org", credential_id=b"sibling")

    def test_only_one_public_signup_can_enroll_for_an_email(self) -> None:
        barrier = Barrier(2)

        def enroll(key_id: bytes) -> bool:
            credential, _ = make_ec_credential(key_id)
            barrier.wait()
            try:
                self.backend.add_initial_credential_for_user(self.email, credential=credential, sign_count=0)
            except CredentialError:
                return False
            return True

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(enroll, [b"first", b"competing"]))
        self.assertCountEqual(results, [True, False])
        (winner,) = self.backend.get_credential_ids_for_user(self.email)
        self.assertIn(winner, (b"first", b"competing"))
        other_credential, _ = make_ec_credential(winner)
        self.backend.add_initial_credential_for_user("other@example.org", credential=other_credential, sign_count=0)

    def test_expired_challenges_remain_until_maintenance(self) -> None:
        expired = Challenge.for_session(bytes(32), session_id="tab", purpose="registration")
        live = Challenge.for_session(b"x" * 32, session_id="tab", purpose="registration")
        now = datetime.now(timezone.utc)
        account = ChallengeAccount(self.email)
        self.backend.save_challenge(expired, account=account, expires_at=now - timedelta(minutes=1))
        self.backend.save_challenge(live, account=account, expires_at=now + timedelta(minutes=1))
        with self.assertRaises(ChallengeError):
            self.backend.get_challenge_account(expired)
        with self.engine.connect() as connection:
            self.assertCountEqual(connection.scalars(select(PendingChallenge.value)), [expired.value, live.value])
        self.assertEqual(self.backend.purge_expired_challenges(), 1)
        self.assertEqual(self.backend.purge_expired_challenges(), 0)
        self.assertEqual(self.backend.get_challenge_account(live), account)

    def test_concurrent_completion_advances_counter_once(self) -> None:
        key, _ = make_ec_credential(b"first")
        self.backend.add_credential_for_user(self.email, credential=key, sign_count=2**32 - 2)
        attempt = Challenge.for_session(bytes(32), session_id="browser", purpose="authentication")
        self.backend.save_challenge(
            attempt,
            account=self.backend.get_authentication_account(self.email),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
        )
        barrier = Barrier(2)

        def finish() -> bool:
            barrier.wait()
            try:
                self.backend.complete_assertion(attempt, email=self.email, credential=key, sign_count=2**32 - 1)
            except ChallengeError:
                return False
            return True

        with ThreadPoolExecutor(2) as pool:
            first, second = pool.submit(finish), pool.submit(finish)
            self.assertCountEqual([first.result(), second.result()], [True, False])
        with self.engine.connect() as connection:
            self.assertEqual(connection.scalar(select(StoredCredential.sign_count)), 2**32 - 1)
