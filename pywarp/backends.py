import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from secrets import token_bytes
from typing import TYPE_CHECKING, Literal

from .credentials import Credential
from .exceptions import ChallengeError, CredentialError

if TYPE_CHECKING:
    from pynamodb.expressions.condition import Condition


@dataclass(frozen=True)
class Challenge:
    value: bytes
    session_binding: bytes
    purpose: Literal["registration", "authentication"]

    def __post_init__(self) -> None:
        if self.purpose not in {"registration", "authentication"}:
            raise ChallengeError("Unknown challenge type")
        if len(self.value) < 16:
            raise ChallengeError("Invalid challenge")

    @classmethod
    def for_session(
        cls, value: bytes, *, session_id: str, purpose: Literal["registration", "authentication"]
    ) -> "Challenge":
        if not isinstance(session_id, str) or not session_id:
            raise ChallengeError("A server-side session ID is required")
        return cls(value, session_binding=hashlib.sha256(session_id.encode()).digest(), purpose=purpose)


@dataclass(frozen=True)
class ChallengeAccount:
    email: str
    credential_ids: frozenset[bytes] = frozenset()
    user_handle: bytes | None = None
    require_user_verification: bool = False


class CredentialStorageBackend:
    def __init__(self) -> None:
        raise NotImplementedError(
            "Implementers should subclass CredentialStorageBackend and pass the subclass instance"
            " when instantiating RelyingPartyManager."
        )

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        """List the account's enrolled credential IDs. Return an empty list for a new account."""
        raise NotImplementedError()

    def get_user_handle(self, email: str) -> bytes:
        """Get or create this account's persistent opaque WebAuthn user ID (1–64 bytes)."""
        raise NotImplementedError()

    def get_authentication_account(self, email: str) -> ChallengeAccount:
        """Read the enrolled credential IDs and user handle without creating an account."""
        ids = frozenset(self.get_credential_ids_for_user(email))
        return ChallengeAccount(email, credential_ids=ids, user_handle=self.get_user_handle(email) if ids else None)

    def get_credential_for_user(self, email: str, *, credential_id: bytes) -> Credential:
        """Return the named credential owned by the account, or raise VerificationError."""
        raise NotImplementedError()

    def add_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        """Add a key atomically, enforcing credential ID uniqueness within the account."""
        raise NotImplementedError()

    def add_initial_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        """Add the first credential atomically, raising CredentialError if the account has any credentials."""
        raise NotImplementedError()

    def replace_credential_for_user(
        self, email: str, *, credential: Credential, expected_credential_id: bytes, sign_count: int
    ) -> None:
        """Rotate only the named key to an unused ID after the application authorizes replacement."""
        raise NotImplementedError()

    def save_challenge(
        self,
        challenge: Challenge,
        *,
        account: ChallengeAccount,
        expires_at: datetime,
        require_user_verification: bool = False,
    ) -> None:
        """Store one attempt with the user-verification policy in force at issuance.

        Backends can implement ``_store_challenge`` to receive the complete account
        snapshot, including any user-verification requirement from the caller.
        """
        if require_user_verification:
            account = replace(account, require_user_verification=True)
        self._store_challenge(challenge, account=account, expires_at=expires_at)

    def _store_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        """Insert the challenge, deadline and account snapshot atomically, rejecting collisions."""
        raise NotImplementedError()

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        """Return the account and UV requirement of a matching, unexpired attempt or raise VerificationError."""
        raise NotImplementedError()

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        """Atomically check the account, binding, purpose and expiry, then consume once or raise VerificationError."""
        raise NotImplementedError()

    def complete_assertion(self, challenge: Challenge, *, email: str, credential: Credential, sign_count: int) -> None:
        """Atomically consume the attempt and advance the still-enrolled credential's signature counter."""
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
        from pynamodb.attributes import MapAttribute

        class UserModel(pynamodb.models.Model):
            class Meta:
                table_name = "pywarp-users"

            email = pynamodb.attributes.UnicodeAttribute(hash_key=True)
            user_handle = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=False)
            # PynamoDB does not annotate the MapAttribute constructor.
            credentials: MapAttribute[str, dict[str, bytes | int]] = MapAttribute(default=dict)  # type: ignore[no-untyped-call]

        class ChallengeModel(pynamodb.models.Model):
            class Meta:
                table_name = "pywarp-challenges"

            value = pynamodb.attributes.BinaryAttribute(hash_key=True, legacy_encoding=False)
            session_binding = pynamodb.attributes.BinaryAttribute(legacy_encoding=False)
            purpose = pynamodb.attributes.UnicodeAttribute()
            email = pynamodb.attributes.UnicodeAttribute()
            credential_ids = pynamodb.attributes.BinarySetAttribute(legacy_encoding=False)
            user_handle = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=False)
            require_user_verification = pynamodb.attributes.BooleanAttribute(default=False)
            expires_at = pynamodb.attributes.TTLAttribute()

        self.UserModel = UserModel
        self.UserModel.create_table(read_capacity_units=1, write_capacity_units=1, wait=True)
        self.ChallengeModel = ChallengeModel
        self.ChallengeModel.create_table(
            read_capacity_units=1, write_capacity_units=1, wait=True, ignore_update_ttl_errors=True
        )

    def get_user_handle(self, email: str) -> bytes:
        model = self.UserModel
        try:
            user = model.get(email, consistent_read=True)
        except model.DoesNotExist:
            user = model(email)
        if user.user_handle is None:
            user.update(actions=[model.user_handle.set(model.user_handle | token_bytes(32))])
        handle = user.user_handle
        if not isinstance(handle, bytes):
            raise CredentialError("Missing stored user handle")
        return handle

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        return list(self.get_authentication_account(email).credential_ids)

    def get_authentication_account(self, email: str) -> ChallengeAccount:
        try:
            user = self.UserModel.get(email, consistent_read=True)
        except self.UserModel.DoesNotExist:
            return ChallengeAccount(email)
        ids = frozenset(bytes.fromhex(key) for key in user.credentials.attribute_values)
        return ChallengeAccount(email, credential_ids=ids, user_handle=user.user_handle)

    def get_credential_for_user(self, email: str, *, credential_id: bytes) -> Credential:
        try:
            user = self.UserModel.get(email, consistent_read=True)
        except self.UserModel.DoesNotExist as exc:
            raise CredentialError("Unknown credential for this account") from exc
        record = user.credentials.attribute_values.get(credential_id.hex(), {})
        public_key = record.get("public_key")
        if not isinstance(public_key, bytes):
            raise CredentialError("Unknown credential for this account")
        return Credential(credential_id, credential_public_key=public_key)

    def add_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        self._write_credential(email, credential=credential, expected_credential_id=None, sign_count=sign_count)

    def add_initial_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        self._write_credential(
            email, credential=credential, expected_credential_id=None, sign_count=sign_count, initial=True
        )

    def replace_credential_for_user(
        self, email: str, *, credential: Credential, expected_credential_id: bytes, sign_count: int
    ) -> None:
        if not expected_credential_id:
            raise CredentialError("The current credential ID is required for replacement")
        self._write_credential(
            email, credential=credential, expected_credential_id=expected_credential_id, sign_count=sign_count
        )

    def _write_credential(
        self,
        email: str,
        *,
        credential: Credential,
        expected_credential_id: bytes | None,
        sign_count: int,
        initial: bool = False,
    ) -> None:
        from pynamodb.exceptions import UpdateError
        from pynamodb.expressions.operand import Path
        from pynamodb.expressions.update import Action

        if not credential.id:
            raise CredentialError("The new credential must have an ID")
        if credential.id == expected_credential_id:
            raise CredentialError("The replacement credential ID must be new")
        model = self.UserModel
        user = model(email)
        credentials = Path(model.credentials)
        destination = credentials[credential.id.hex()]
        condition: Condition = destination.does_not_exist()
        if initial:
            condition = credentials == {}
        actions: list[Action] = [
            destination.set({"public_key": bytes(credential.public_key), "sign_count": sign_count})
        ]
        try:
            if expected_credential_id is None:
                # DynamoDB requires the parent map to exist before writing a nested key.
                user.update(actions=[model.credentials.set(model.credentials | {})])
            else:
                source = credentials[expected_credential_id.hex()]
                condition &= source.exists()
                actions.append(source.remove())
            user.update(actions=actions, condition=condition)
        except UpdateError as exc:
            if exc.cause_response_code == "ConditionalCheckFailedException":
                raise CredentialError("The account credential changed or already exists") from exc
            raise

    def _store_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        self.ChallengeModel(
            challenge.value,
            session_binding=challenge.session_binding,
            purpose=challenge.purpose,
            email=account.email,
            credential_ids=set(account.credential_ids),
            user_handle=account.user_handle,
            require_user_verification=account.require_user_verification,
            expires_at=expires_at,
        ).save(condition=self.ChallengeModel.value.does_not_exist())

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        try:
            record = self.ChallengeModel.get(challenge.value, consistent_read=True)
        except self.ChallengeModel.DoesNotExist as exc:
            raise ChallengeError("Invalid or expired challenge") from exc
        if (
            record.session_binding != challenge.session_binding
            or record.purpose != challenge.purpose
            or record.expires_at <= datetime.now(timezone.utc)
        ):
            raise ChallengeError("Invalid or expired challenge")
        return ChallengeAccount(
            record.email,
            credential_ids=frozenset(record.credential_ids or ()),
            user_handle=record.user_handle,
            require_user_verification=record.require_user_verification,
        )

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        from pynamodb.exceptions import DeleteError

        model = self.ChallengeModel
        try:
            model(challenge.value).delete(condition=self._challenge_condition(challenge, email=email))
        except DeleteError as exc:
            if exc.cause_response_code == "ConditionalCheckFailedException":
                raise ChallengeError("Invalid or expired challenge") from exc
            raise

    def _challenge_condition(self, challenge: Challenge, *, email: str) -> "Condition":
        model = self.ChallengeModel
        condition: Condition = (
            (model.session_binding == challenge.session_binding)
            & (model.purpose == challenge.purpose)
            & (model.email == email)
            & (model.expires_at > datetime.now(timezone.utc))
        )
        return condition

    def complete_assertion(self, challenge: Challenge, *, email: str, credential: Credential, sign_count: int) -> None:
        from pynamodb.exceptions import TransactWriteError
        from pynamodb.expressions.operand import Path
        from pynamodb.transactions import TransactWrite

        if challenge.purpose != "authentication" or not credential.id:
            raise ChallengeError("Invalid authentication attempt")
        users = self.UserModel
        entry = Path(users.credentials)[credential.id.hex()]
        current_key = entry["public_key"] == bytes(credential.public_key)
        counter = entry["sign_count"]
        counter_condition = counter == 0 if sign_count == 0 else counter < sign_count
        try:
            with TransactWrite(connection=users._get_connection().connection) as transaction:
                transaction.update(
                    users(email), actions=[counter.set(sign_count)], condition=current_key & counter_condition
                )
                transaction.delete(
                    self.ChallengeModel(challenge.value), condition=self._challenge_condition(challenge, email=email)
                )
        except TransactWriteError as exc:
            if any(reason and reason.code == "ConditionalCheckFailed" for reason in exc.cancellation_reasons):
                raise ChallengeError("Challenge, credential, or signature counter is no longer valid") from exc
            raise
