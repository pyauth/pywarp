from datetime import datetime

from django.db import DEFAULT_DB_ALIAS, IntegrityError, transaction
from django.db.models import F, QuerySet
from django.db.models.functions import Now

from pywarp.backends import Challenge, ChallengeAccount, CredentialStorageBackend
from pywarp.credentials import Credential
from pywarp.exceptions import ChallengeError, CredentialError

from .models import Account, EnrolledCredential, PendingChallenge


class DjangoBackend(CredentialStorageBackend):
    """Store WebAuthn state with Django's ORM on one transactional database alias."""

    def __init__(self, database: str = DEFAULT_DB_ALIAS) -> None:
        self.database = database

    def get_user_handle(self, email: str) -> bytes:
        account, _ = Account.objects.using(self.database).get_or_create(email=email)
        return bytes(account.user_handle)

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        credentials = EnrolledCredential.objects.using(self.database).filter(account_id=email)
        return [bytes(value) for value in credentials.values_list("credential_id", flat=True)]

    def get_authentication_account(self, email: str) -> ChallengeAccount:
        keys = EnrolledCredential.objects.using(self.database).filter(account_id=email)
        rows = list(keys.values_list("credential_id", "account__user_handle"))
        if not rows:
            return ChallengeAccount(email)
        return ChallengeAccount(
            email, credential_ids=frozenset(bytes(key) for key, _ in rows), user_handle=bytes(rows[0][1])
        )

    def get_credential_for_user(self, email: str, *, credential_id: bytes) -> Credential:
        try:
            row = EnrolledCredential.objects.using(self.database).get(account_id=email, credential_id=credential_id)
        except EnrolledCredential.DoesNotExist as exc:
            raise CredentialError("Unknown credential for this account") from exc
        return Credential(credential_id, credential_public_key=bytes(row.public_key))

    def add_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        if not credential.id:
            raise CredentialError("The credential must have an ID")
        try:
            with transaction.atomic(using=self.database):
                account, _ = Account.objects.using(self.database).get_or_create(email=email)
                EnrolledCredential.objects.using(self.database).create(
                    account=account,
                    credential_id=credential.id,
                    public_key=bytes(credential.public_key),
                    sign_count=sign_count,
                )
        except IntegrityError as exc:
            raise CredentialError("Unable to add credential to account") from exc

    def add_initial_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        """Enroll the account's first credential while serializing competing signup attempts."""
        if not credential.id:
            raise CredentialError("The credential must have an ID")
        self.get_user_handle(email)
        with transaction.atomic(using=self.database):
            # A write locks the account before checking its keys on PostgreSQL and SQLite.
            accounts = Account.objects.using(self.database).filter(pk=email)
            if accounts.update(user_handle=F("user_handle")) != 1:
                raise CredentialError("Account no longer exists")
            if EnrolledCredential.objects.using(self.database).filter(account_id=email).exists():
                raise CredentialError("Account already has an enrolled credential")
            self.add_credential_for_user(email, credential=credential, sign_count=sign_count)

    def replace_credential_for_user(
        self, email: str, *, credential: Credential, expected_credential_id: bytes, sign_count: int
    ) -> None:
        if not credential.id or not expected_credential_id or credential.id == expected_credential_id:
            raise CredentialError("A new credential ID and the existing credential ID are required")
        try:
            with transaction.atomic(using=self.database):
                changed = (
                    EnrolledCredential.objects.using(self.database)
                    .filter(account_id=email, credential_id=expected_credential_id)
                    .update(credential_id=credential.id, public_key=bytes(credential.public_key), sign_count=sign_count)
                )
        except IntegrityError as exc:
            raise CredentialError("Replacement credential already exists") from exc
        if changed != 1:
            raise CredentialError("Unknown credential for this account")

    def _store_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        try:
            with transaction.atomic(using=self.database):
                PendingChallenge.objects.using(self.database).create(
                    value=challenge.value,
                    session_binding=challenge.session_binding,
                    purpose=challenge.purpose,
                    email=account.email,
                    credential_ids=[key.hex() for key in account.credential_ids],
                    user_handle=account.user_handle,
                    require_user_verification=account.require_user_verification,
                    expires_at=expires_at,
                )
        except IntegrityError as exc:
            raise ChallengeError("Unable to create challenge") from exc

    def _pending(self, challenge: Challenge) -> QuerySet[PendingChallenge]:
        return PendingChallenge.objects.using(self.database).filter(
            value=challenge.value,
            session_binding=challenge.session_binding,
            purpose=challenge.purpose,
            expires_at__gt=Now(),
        )

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        try:
            row = self._pending(challenge).get()
        except PendingChallenge.DoesNotExist as exc:
            raise ChallengeError("Invalid or expired challenge") from exc
        return ChallengeAccount(
            row.email,
            credential_ids=frozenset(bytes.fromhex(key) for key in row.credential_ids),
            user_handle=bytes(row.user_handle) if row.user_handle is not None else None,
            require_user_verification=row.require_user_verification,
        )

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        count, _ = self._pending(challenge).filter(email=email).delete()
        if count != 1:
            raise ChallengeError("Invalid or expired challenge")

    def complete_assertion(self, challenge: Challenge, *, email: str, credential: Credential, sign_count: int) -> None:
        if challenge.purpose != "authentication" or not credential.id:
            raise ChallengeError("Invalid authentication attempt")
        with transaction.atomic(using=self.database):
            self.consume_challenge(challenge, email=email)
            key = EnrolledCredential.objects.using(self.database).filter(
                account_id=email, credential_id=credential.id, public_key=bytes(credential.public_key)
            )
            counter = key.filter(sign_count=0) if sign_count == 0 else key.filter(sign_count__lt=sign_count)
            if counter.update(sign_count=sign_count) != 1:
                raise CredentialError("Credential changed or signature counter did not advance")

    def purge_expired_challenges(self) -> int:
        """Delete abandoned attempts whose verification deadline has passed and return the row count."""
        count, _ = PendingChallenge.objects.using(self.database).filter(expires_at__lte=Now()).delete()
        return count
