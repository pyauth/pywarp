import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from .credentials import Credential
from .exceptions import VerificationError


@dataclass(frozen=True)
class Challenge:
    value: bytes
    session_binding: bytes
    purpose: Literal["registration", "authentication"]

    def __post_init__(self) -> None:
        if self.purpose not in {"registration", "authentication"}:
            raise VerificationError("Unknown challenge type")
        if len(self.value) != 32:
            raise VerificationError("Invalid challenge")

    @classmethod
    def for_session(
        cls, value: bytes, session_id: str, purpose: Literal["registration", "authentication"]
    ) -> "Challenge":
        if not isinstance(session_id, str) or not session_id:
            raise VerificationError("A server-side session ID is required")
        return cls(value, hashlib.sha256(session_id.encode()).digest(), purpose)


@dataclass(frozen=True)
class ChallengeAccount:
    email: str
    credential_ids: frozenset[bytes] = frozenset()
    user_handle: bytes | None = None


class CredentialStorageBackend:
    def __init__(self) -> None:
        raise NotImplementedError(
            "Implementers should subclass CredentialStorageBackend and pass the subclass instance"
            " when instantiating RelyingPartyManager."
        )

    def get_credential_by_email(self, email: str) -> Credential:
        raise NotImplementedError()

    def get_user_handle(self, email: str) -> bytes:
        """Return the stable WebAuthn user ID issued to this account at registration."""
        return email.encode()

    def add_credential_for_user(self, email: str, credential: Credential) -> None:
        """Atomically enroll the first credential. Reject a second enrollment for the account."""
        raise NotImplementedError()

    def replace_credential_for_user(self, email: str, credential: Credential, *, expected_credential_id: bytes) -> None:
        """Replace the expected key after the application has separately authorized account recovery or rotation."""
        raise NotImplementedError()

    def save_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        """Create an independent attempt. Reject collisions without replacing a previous attempt."""
        raise NotImplementedError()

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        """Return the account of a matching, unexpired attempt. Otherwise raise VerificationError."""
        raise NotImplementedError()

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        """Atomically check the account, binding, purpose and expiry, then consume once or raise VerificationError."""
        raise NotImplementedError()


class DynamoBackend(CredentialStorageBackend):
    """Store credentials in pywarp-users and pending ceremonies in pywarp-challenges.

    The challenge table needs DescribeTable, CreateTable, UpdateTimeToLive, PutItem,
    GetItem and DeleteItem. DynamoDB TTL removes abandoned records in the background.
    Both challenge reads and conditional deletes enforce expiry independently.
    """

    def __init__(self) -> None:
        import pynamodb.attributes
        import pynamodb.models

        class UserModel(pynamodb.models.Model):
            class Meta:
                table_name = "pywarp-users"

            email = pynamodb.attributes.UnicodeAttribute(hash_key=True)
            registration_challenge = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            authentication_challenge = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            credential_id = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            credential_public_key = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)

        class ChallengeModel(pynamodb.models.Model):
            class Meta:
                table_name = "pywarp-challenges"

            value = pynamodb.attributes.BinaryAttribute(hash_key=True, legacy_encoding=False)
            session_binding = pynamodb.attributes.BinaryAttribute(legacy_encoding=False)
            purpose = pynamodb.attributes.UnicodeAttribute()
            email = pynamodb.attributes.UnicodeAttribute()
            credential_ids = pynamodb.attributes.BinarySetAttribute(legacy_encoding=False)
            # Read challenges that were issued before multiple credentials were supported.
            credential_id = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=False)
            user_handle = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=False)
            expires_at = pynamodb.attributes.TTLAttribute()

        self.UserModel = UserModel
        self.UserModel.create_table(read_capacity_units=1, write_capacity_units=1, wait=True)
        self.ChallengeModel = ChallengeModel
        self.ChallengeModel.create_table(
            read_capacity_units=1, write_capacity_units=1, wait=True, ignore_update_ttl_errors=True
        )

    def get_credential_by_email(self, email: str) -> Credential:
        user = self.UserModel.get(email, consistent_read=True)
        return Credential(credential_id=user.credential_id, credential_public_key=user.credential_public_key)

    def add_credential_for_user(self, email: str, credential: Credential) -> None:
        self._write_credential(email, credential, expected_credential_id=None)

    def replace_credential_for_user(self, email: str, credential: Credential, *, expected_credential_id: bytes) -> None:
        if not expected_credential_id:
            raise ValueError("The current credential ID is required for replacement")
        self._write_credential(email, credential, expected_credential_id=expected_credential_id)

    def _write_credential(self, email: str, credential: Credential, *, expected_credential_id: bytes | None) -> None:
        from pynamodb.exceptions import UpdateError

        if not credential.id:
            raise ValueError("The new credential must have an ID")
        model = self.UserModel
        if expected_credential_id is None:
            condition = model.credential_id.does_not_exist() & model.credential_public_key.does_not_exist()
        else:
            condition = model.credential_id == expected_credential_id
        try:
            model(email).update(
                actions=[
                    model.credential_id.set(credential.id),
                    model.credential_public_key.set(bytes(credential.public_key)),
                ],
                condition=condition,
            )
        except UpdateError as exc:
            if exc.cause_response_code == "ConditionalCheckFailedException":
                raise ValueError("The account credential changed or already exists") from exc
            raise

    def save_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        self.ChallengeModel(
            challenge.value,
            session_binding=challenge.session_binding,
            purpose=challenge.purpose,
            email=account.email,
            credential_ids=set(account.credential_ids),
            user_handle=account.user_handle,
            expires_at=expires_at,
        ).save(condition=self.ChallengeModel.value.does_not_exist())

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        try:
            record = self.ChallengeModel.get(challenge.value, consistent_read=True)
        except self.ChallengeModel.DoesNotExist:
            raise VerificationError("Invalid or expired challenge") from None
        if (
            record.session_binding != challenge.session_binding
            or record.purpose != challenge.purpose
            or record.expires_at <= datetime.now(timezone.utc)
        ):
            raise VerificationError("Invalid or expired challenge")
        credential_ids = record.credential_ids
        if credential_ids is None:
            credential_ids = {record.credential_id} if record.credential_id else set()
        return ChallengeAccount(record.email, frozenset(credential_ids), record.user_handle)

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        from pynamodb.exceptions import DeleteError

        model = self.ChallengeModel
        try:
            model(challenge.value).delete(
                condition=(
                    (model.session_binding == challenge.session_binding)
                    & (model.purpose == challenge.purpose)
                    & (model.email == email)
                    & (model.expires_at > datetime.now(timezone.utc))
                )
            )
        except DeleteError as exc:
            if exc.cause_response_code == "ConditionalCheckFailedException":
                raise VerificationError("Invalid or expired challenge") from exc
            raise
