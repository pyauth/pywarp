"""Shared ceremony storage tests. A TestCase mixing these in supplies a fresh self.backend in setUp."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from secrets import token_bytes
from typing import TYPE_CHECKING

from pywarp import Credential, CredentialError, VerificationError
from pywarp.backends import AccountSnapshot, Challenge, CredentialStorageBackend
from test import make_ec_credential

if TYPE_CHECKING:
    from unittest import TestCase as _Assertions
else:
    # unittest discovery should collect only the concrete backend fixtures.
    _Assertions = object


class CeremonyBackendContract(_Assertions):
    backend: CredentialStorageBackend

    def _account_with_key(self) -> tuple[AccountSnapshot, Credential]:
        email = "contract@example.org"
        self.backend.get_or_create_user_handle(email)
        credential, _ = make_ec_credential(b"first")
        self.backend.add_credential_for_user(email, credential=credential, sign_count=0)
        return self.backend.get_authentication_account(email), credential

    def _issue(self, account: AccountSnapshot, *, expires_at: datetime | None = None) -> Challenge:
        challenge = Challenge.for_session(token_bytes(32), session_id="browser", purpose="authentication")
        self.backend.save_challenge(
            challenge,
            account=account,
            expires_at=expires_at or datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        return challenge

    def test_overlapping_challenges_keep_their_issued_accounts_and_uv(self) -> None:
        account, _ = self._account_with_key()
        first = self._issue(account)

        sibling, _ = make_ec_credential(b"second")
        self.backend.add_credential_for_user(account.email, credential=sibling, sign_count=0)
        updated = replace(self.backend.get_authentication_account(account.email), require_user_verification=True)
        second = self._issue(updated)

        with self.assertRaises(VerificationError):
            self.backend.save_challenge(
                first, account=AccountSnapshot("other@example.org"), expires_at=datetime.now(timezone.utc)
            )
        self.assertEqual(account.credential_ids, frozenset({b"first"}))
        self.assertEqual(updated.credential_ids, frozenset({b"first", b"second"}))
        self.assertIsNotNone(account.user_handle)
        self.assertEqual(self.backend.get_challenge_account(second), updated)
        self.backend.consume_challenge(second, email=account.email)
        with self.assertRaises(VerificationError):
            self.backend.consume_challenge(second, email=account.email)
        self.assertEqual(self.backend.get_challenge_account(first), account)
        self.backend.consume_challenge(first, email=account.email)

    def test_session_purpose_and_account_bind_the_pending_attempt(self) -> None:
        account, key = self._account_with_key()
        issued = self._issue(account)
        for mismatch in (
            Challenge.for_session(issued.value, session_id="other browser", purpose="authentication"),
            Challenge.for_session(issued.value, session_id="browser", purpose="registration"),
        ):
            with self.subTest(mismatch=mismatch):
                with self.assertRaises(VerificationError):
                    self.backend.get_challenge_account(mismatch)
                with self.assertRaises(VerificationError):
                    self.backend.consume_challenge(mismatch, email=account.email)
                with self.assertRaises(VerificationError):
                    self.backend.complete_assertion(mismatch, email=account.email, credential=key, sign_count=1)
        with self.assertRaises(VerificationError):
            self.backend.consume_challenge(issued, email="other@example.org")
        other = "other@example.org"
        self.backend.get_or_create_user_handle(other)
        other_key, _ = make_ec_credential(b"other")
        self.backend.add_credential_for_user(other, credential=other_key, sign_count=0)
        with self.assertRaises(VerificationError):
            self.backend.complete_assertion(issued, email=other, credential=other_key, sign_count=1)
        self.assertEqual(self.backend.get_challenge_account(issued), account)
        self.backend.complete_assertion(issued, email=account.email, credential=key, sign_count=1)

        registration = Challenge.for_session(token_bytes(32), session_id="browser", purpose="registration")
        self.backend.save_challenge(
            registration, account=account, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5)
        )
        with self.assertRaises(VerificationError):
            self.backend.complete_assertion(registration, email=account.email, credential=key, sign_count=2)
        self.backend.consume_challenge(registration, email=account.email)

    def test_expired_challenge_cannot_be_read_consumed_or_completed(self) -> None:
        account, key = self._account_with_key()
        expired = self._issue(account, expires_at=datetime.now(timezone.utc) - timedelta(seconds=30))
        with self.assertRaises(VerificationError):
            self.backend.get_challenge_account(expired)
        with self.assertRaises(VerificationError):
            self.backend.consume_challenge(expired, email=account.email)
        with self.assertRaises(VerificationError):
            self.backend.complete_assertion(expired, email=account.email, credential=key, sign_count=1)
        self.backend.complete_assertion(self._issue(account), email=account.email, credential=key, sign_count=1)

    def test_failed_assertion_keeps_the_counter_and_challenge_for_retry(self) -> None:
        account, key = self._account_with_key()
        for counter in (0, 0, 5):
            challenge = self._issue(account)
            self.backend.complete_assertion(challenge, email=account.email, credential=key, sign_count=counter)
            with self.assertRaises(VerificationError):
                self.backend.complete_assertion(challenge, email=account.email, credential=key, sign_count=counter + 1)
        pending = self._issue(account)
        other_key, _ = make_ec_credential(b"first")
        for credential, counter in ((key, 0), (key, 4), (key, 5), (other_key, 6)):
            with self.assertRaises(VerificationError):
                self.backend.complete_assertion(pending, email=account.email, credential=credential, sign_count=counter)
            self.assertEqual(self.backend.get_challenge_account(pending), account)
        self.backend.complete_assertion(pending, email=account.email, credential=key, sign_count=6)
        with self.assertRaises(VerificationError):
            self.backend.get_challenge_account(pending)


class RemovableCredentialBackendContract(CeremonyBackendContract):
    """Additional storage checks for backends implementing credential removal."""

    def test_removal_is_account_scoped_and_applies_to_pending_attempts(self) -> None:
        account, key = self._account_with_key()
        assert key.id is not None
        sibling, _ = make_ec_credential(b"sibling")
        self.backend.add_credential_for_user(account.email, credential=sibling, sign_count=0)
        other = "other@example.org"
        self.backend.add_credential_for_user(other, credential=key, sign_count=0)
        pending = self._issue(self.backend.get_authentication_account(account.email))

        self.backend.remove_credential_for_user(account.email, credential_id=key.id)
        with self.assertRaises(CredentialError):
            self.backend.remove_credential_for_user(account.email, credential_id=key.id)
        with self.assertRaises(VerificationError):
            self.backend.complete_assertion(pending, email=account.email, credential=key, sign_count=1)
        self.backend.complete_assertion(pending, email=account.email, credential=sibling, sign_count=1)
        self.assertEqual(self.backend.get_credential_ids_for_user(account.email), [b"sibling"])
        self.assertEqual(self.backend.get_credential_ids_for_user(other), [key.id])

        self.backend.remove_credential_for_user(account.email, credential_id=b"sibling")
        self.assertEqual(self.backend.get_credential_ids_for_user(account.email), [])
        self.assertEqual(self.backend.get_or_create_user_handle(account.email), account.user_handle)
