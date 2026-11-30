import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier

from sqlalchemy import create_engine, func, select

from pywarp import ChallengeError, CredentialError
from pywarp.backends import Challenge, ChallengeAccount
from pywarp.sqlalchemy import Account, SQLAlchemyBackend, StoredCredential
from test import make_ec_credential


class TestSQLAlchemyBackend(unittest.TestCase):
    email = "owner@example.org"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = create_engine(f"sqlite:///{Path(directory.name) / 'data.sqlite'}")
        self.addCleanup(self.engine.dispose)
        self.store = SQLAlchemyBackend(self.engine)
        self.store.metadata.create_all(self.engine)
        self.attempt = Challenge.for_session(bytes(32), session_id="session", purpose="authentication")
        self.key, _ = make_ec_credential(b"first")
        self.account = ChallengeAccount(self.email, credential_ids=frozenset({b"first"}), user_handle=b"opaque")
        self.deadline = datetime.now(timezone.utc) + timedelta(minutes=1)

    def test_accounts_and_rotation(self) -> None:
        self.assertEqual(self.store.get_authentication_account(self.email), ChallengeAccount(self.email))
        with self.engine.connect() as connection:
            self.assertEqual(connection.scalar(select(func.count()).select_from(Account)), 0)
        with ThreadPoolExecutor(4) as pool:
            handles = set(pool.map(self.store.get_user_handle, [self.email] * 8))
        self.assertEqual(len(handles), 1)
        self.store.add_credential_for_user(self.email, credential=self.key, sign_count=3)
        sibling, _ = make_ec_credential(b"sibling")
        self.store.add_credential_for_user(self.email, credential=sibling, sign_count=4)
        with self.assertRaises(CredentialError):
            self.store.add_credential_for_user(self.email, credential=self.key, sign_count=0)
        with self.assertRaises(CredentialError):
            self.store.replace_credential_for_user(
                self.email, expected_credential_id=b"first", credential=sibling, sign_count=0
            )
        replacement, _ = make_ec_credential(b"replacement")
        self.store.replace_credential_for_user(
            self.email, expected_credential_id=b"first", credential=replacement, sign_count=0
        )
        self.assertEqual(
            self.store.get_authentication_account(self.email),
            ChallengeAccount(
                self.email, user_handle=handles.pop(), credential_ids=frozenset({b"sibling", b"replacement"})
            ),
        )
        self.assertEqual(
            bytes(self.store.get_credential_for_user(self.email, credential_id=b"sibling").public_key),
            bytes(sibling.public_key),
        )
        with self.assertRaises(CredentialError):
            self.store.get_credential_for_user("other@example.org", credential_id=b"sibling")

    def test_challenge_binding_collision_and_expiry(self) -> None:
        self.store.save_challenge(self.attempt, account=self.account, expires_at=self.deadline)
        with self.assertRaises(ChallengeError):
            self.store.save_challenge(
                self.attempt, account=ChallengeAccount("other@example.org"), expires_at=self.deadline
            )
        for other in (
            Challenge.for_session(self.attempt.value, session_id="other", purpose="authentication"),
            Challenge.for_session(self.attempt.value, session_id="session", purpose="registration"),
        ):
            with self.assertRaises(ChallengeError):
                self.store.get_challenge_account(other)
            with self.assertRaises(ChallengeError):
                self.store.consume_challenge(other, email=self.email)
        with self.assertRaises(ChallengeError):
            self.store.consume_challenge(self.attempt, email="other@example.org")
        self.assertEqual(self.store.get_challenge_account(self.attempt), self.account)
        self.store.consume_challenge(self.attempt, email=self.email)
        self.store.save_challenge(self.attempt, account=self.account, expires_at=self.deadline - timedelta(days=1))
        with self.assertRaises(ChallengeError):
            self.store.get_challenge_account(self.attempt)

    def test_atomic_completion_and_counter(self) -> None:
        self.store.add_credential_for_user(self.email, credential=self.key, sign_count=0)
        for next_count in (0, 0, 2**32 - 2):
            self.store.save_challenge(self.attempt, account=self.account, expires_at=self.deadline)
            self.store.complete_assertion(self.attempt, email=self.email, credential=self.key, sign_count=next_count)
        self.store.save_challenge(self.attempt, account=self.account, expires_at=self.deadline)
        wrong_key, _ = make_ec_credential(b"first")
        for key, count in ((self.key, 0), (self.key, 3), (self.key, 2**32 - 2), (wrong_key, 2**32 - 1)):
            with self.assertRaises(CredentialError):
                self.store.complete_assertion(self.attempt, email=self.email, credential=key, sign_count=count)
            self.assertEqual(self.store.get_challenge_account(self.attempt), self.account)
        barrier = Barrier(2)

        def finish() -> bool:
            barrier.wait()
            try:
                self.store.complete_assertion(self.attempt, email=self.email, credential=self.key, sign_count=2**32 - 1)
            except ChallengeError:
                return False
            return True

        with ThreadPoolExecutor(2) as pool:
            first, second = pool.submit(finish), pool.submit(finish)
            self.assertCountEqual([first.result(), second.result()], [True, False])
        with self.engine.connect() as connection:
            self.assertEqual(connection.scalar(select(StoredCredential.sign_count)), 2**32 - 1)
