import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from secrets import token_bytes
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
        if len(self.value) < 16:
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

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        """List the account's enrolled credential IDs. Return an empty list for a new account."""
        raise NotImplementedError()

    def get_user_handle(self, email: str) -> bytes:
        """Get or create this account's persistent opaque WebAuthn user ID (1–64 bytes)."""
        raise NotImplementedError()

    def get_credential_for_user(self, email: str, credential_id: bytes) -> Credential:
        """Return the named credential owned by the account, or raise VerificationError."""
        raise NotImplementedError()

    def get_credential_by_email(self, email: str) -> Credential:
        """Return the account's sole credential for callers using the single-key API."""
        ids = self.get_credential_ids_for_user(email)
        if not ids:
            raise VerificationError("No credentials are enrolled for this account")
        if len(ids) > 1:
            raise VerificationError("Multiple credentials are enrolled. Select one with get_credential_for_user")
        return self.get_credential_for_user(email, ids[0])

    def add_credential_for_user(self, email: str, credential: Credential) -> None:
        """Add a key atomically, enforcing credential ID uniqueness within the account."""
        raise NotImplementedError()

    def replace_credential_for_user(self, email: str, credential: Credential, *, expected_credential_id: bytes) -> None:
        """Rotate only the named key to an unused ID after the application authorizes replacement."""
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
        from pynamodb.attributes import MapAttribute

        class UserModel(pynamodb.models.Model):
            class Meta:
                table_name = "pywarp-users"

            email = pynamodb.attributes.UnicodeAttribute(hash_key=True)
            user_handle = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=False)
            registration_challenge = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            authentication_challenge = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            credential_id = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            credential_public_key = pynamodb.attributes.BinaryAttribute(null=True, legacy_encoding=True)
            # PynamoDB does not annotate the MapAttribute constructor.
            credential_keys: MapAttribute[str, bytes] = MapAttribute(null=True)  # type: ignore[no-untyped-call]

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
            raise VerificationError("Missing stored user handle")
        return handle

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        try:
            user = self.UserModel.get(email, consistent_read=True)
        except self.UserModel.DoesNotExist:
            return []
        ids = [user.credential_id] if user.credential_id and user.credential_public_key else []
        if user.credential_keys is not None:
            ids.extend(bytes.fromhex(key) for key in user.credential_keys.attribute_values)
        return ids

    def get_credential_for_user(self, email: str, credential_id: bytes) -> Credential:
        try:
            user = self.UserModel.get(email, consistent_read=True)
        except self.UserModel.DoesNotExist:
            raise VerificationError("Unknown credential for this account") from None
        public_key = None
        if user.credential_id == credential_id:
            public_key = user.credential_public_key
        elif user.credential_keys is not None:
            public_key = user.credential_keys.attribute_values.get(credential_id.hex())
        if not isinstance(public_key, bytes):
            raise VerificationError("Unknown credential for this account")
        return Credential(credential_id, public_key)

    def add_credential_for_user(self, email: str, credential: Credential) -> None:
        self._write_credential(email, credential, expected_credential_id=None)

    def replace_credential_for_user(self, email: str, credential: Credential, *, expected_credential_id: bytes) -> None:
        if not expected_credential_id:
            raise VerificationError("The current credential ID is required for replacement")
        self._write_credential(email, credential, expected_credential_id=expected_credential_id)

    def _write_credential(self, email: str, credential: Credential, *, expected_credential_id: bytes | None) -> None:
        from pynamodb.exceptions import UpdateError
        from pynamodb.expressions.operand import Path
        from pynamodb.expressions.update import Action

        if not credential.id:
            raise VerificationError("The new credential must have an ID")
        if credential.id == expected_credential_id:
            raise VerificationError("The replacement credential ID must be new")
        model = self.UserModel
        user = model(email)
        keys = Path(model.credential_keys)
        destination = keys[credential.id.hex()]
        condition = destination.does_not_exist() & (
            model.credential_id.does_not_exist() | (model.credential_id != credential.id)
        )
        public_key = bytes(credential.public_key)
        actions: list[Action] = [destination.set(public_key)]
        try:
            if expected_credential_id is None:
                # DynamoDB requires the parent map to exist before writing a nested key.
                user.update(actions=[model.credential_keys.set(model.credential_keys | {})])
            else:
                user = model.get(email, consistent_read=True)
                if user.credential_id == expected_credential_id:
                    # Existing installations keep their original key in these two attributes.
                    condition &= (model.credential_id == expected_credential_id) & model.credential_public_key.exists()
                    actions = [model.credential_id.set(credential.id), model.credential_public_key.set(public_key)]
                else:
                    source = keys[expected_credential_id.hex()]
                    condition &= source.exists()
                    actions.append(source.remove())
            user.update(actions=actions, condition=condition)
        except model.DoesNotExist:
            raise VerificationError("Unknown credential for this account") from None
        except UpdateError as exc:
            if exc.cause_response_code == "ConditionalCheckFailedException":
                raise VerificationError("The account credential changed or already exists") from exc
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
