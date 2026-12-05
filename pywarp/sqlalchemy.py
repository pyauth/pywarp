"""Synchronous SQLAlchemy storage for PyWARP, with a transaction per backend operation."""

from datetime import datetime, timezone
from secrets import token_bytes

from sqlalchemy import JSON, BigInteger, ForeignKey, String, and_, delete, false, insert, select, update
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.sql.elements import ColumnElement

from .backends import Challenge, ChallengeAccount, CredentialStorageBackend
from .credentials import Credential
from .exceptions import ChallengeError, CredentialError


class _Base(DeclarativeBase):
    pass


class Account(_Base):
    """An account's persistent opaque WebAuthn user handle."""

    __tablename__ = "pywarp_account"
    email: Mapped[str] = mapped_column(String(320), primary_key=True)
    user_handle: Mapped[bytes] = mapped_column(unique=True)


class StoredCredential(_Base):
    """A public key and its current authenticator signature counter."""

    __tablename__ = "pywarp_credential"
    email: Mapped[str] = mapped_column(ForeignKey(Account.email), primary_key=True)
    credential_id: Mapped[bytes] = mapped_column(primary_key=True)
    public_key: Mapped[bytes]
    sign_count: Mapped[int] = mapped_column(BigInteger)


class PendingChallenge(_Base):
    """The account and eligible credential IDs captured when an attempt starts."""

    __tablename__ = "pywarp_challenge"
    value: Mapped[bytes] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320))
    session_binding: Mapped[bytes]
    purpose: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[datetime] = mapped_column(index=True)
    credential_ids: Mapped[list[str]] = mapped_column(JSON)
    user_handle: Mapped[bytes | None]
    require_user_verification: Mapped[bool] = mapped_column(server_default=false())


def _utc_now() -> datetime:
    # Store and compare UTC uniformly, including on SQLite, which drops timezone information.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _valid_challenge(challenge: Challenge) -> ColumnElement[bool]:
    return and_(
        PendingChallenge.value == challenge.value,
        PendingChallenge.session_binding == challenge.session_binding,
        PendingChallenge.purpose == challenge.purpose,
        PendingChallenge.expires_at > _utc_now(),
    )


def _consume(challenge: Challenge, *, email: str, connection: Connection) -> None:
    statement = delete(PendingChallenge).where(_valid_challenge(challenge), PendingChallenge.email == email)
    if connection.execute(statement).rowcount != 1:
        raise ChallengeError("Invalid or expired challenge")


class SQLAlchemyBackend(CredentialStorageBackend):
    """Store credentials and challenges using a synchronous SQLAlchemy 2 engine.

    Create tables during deployment with ``SQLAlchemyBackend.metadata.create_all(engine)``
    or include the metadata in your application's migrations. Operations own their
    transactions independently of the application's ORM session. Use a transactional
    database and engine isolation level, such as the defaults for SQLite and PostgreSQL.
    """

    metadata = _Base.metadata

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def get_user_handle(self, email: str) -> bytes:
        statement = select(Account.user_handle).where(Account.email == email)
        with Session(self.engine) as session:
            existing = session.scalars(statement).one_or_none()
        if existing is not None:
            return existing
        handle = token_bytes(32)
        try:
            with self.engine.begin() as connection:
                connection.execute(insert(Account).values(email=email, user_handle=handle))
        except IntegrityError:
            # A concurrent enrollment may have committed its handle first.
            with Session(self.engine) as session:
                existing = session.scalars(statement).one_or_none()
            if existing is None:
                raise
            return existing
        return handle

    def get_credential_ids_for_user(self, email: str) -> list[bytes]:
        with Session(self.engine) as session:
            return list(session.scalars(select(StoredCredential.credential_id).where(StoredCredential.email == email)))

    def get_authentication_account(self, email: str) -> ChallengeAccount:
        statement = (
            select(Account.user_handle, StoredCredential.credential_id)
            .outerjoin(StoredCredential, StoredCredential.email == Account.email)
            .where(Account.email == email)
        )
        with Session(self.engine) as session:
            rows = session.execute(statement).all()
        return ChallengeAccount(
            email,
            user_handle=rows[0][0] if rows else None,
            credential_ids=frozenset(key_id for _, key_id in rows if key_id is not None),
        )

    def get_credential_for_user(self, email: str, *, credential_id: bytes) -> Credential:
        with Session(self.engine) as session:
            record = session.get(StoredCredential, (email, credential_id))
            if record is None:
                raise CredentialError("Unknown credential for this account")
            return Credential(credential_id, credential_public_key=record.public_key)

    def add_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        self._insert_credential(email, credential=credential, sign_count=sign_count, initial=False)

    def add_initial_credential_for_user(self, email: str, *, credential: Credential, sign_count: int) -> None:
        self._insert_credential(email, credential=credential, sign_count=sign_count, initial=True)

    def _insert_credential(self, email: str, *, credential: Credential, sign_count: int, initial: bool) -> None:
        if not credential.id:
            raise CredentialError("A credential ID is required")
        self.get_user_handle(email)
        try:
            with self.engine.begin() as connection:
                if initial:
                    # A write to the account serializes competing sign-ups even on SQLite,
                    # where SELECT FOR UPDATE has no effect. Read credentials after taking the lock.
                    connection.execute(
                        update(Account).where(Account.email == email).values(user_handle=Account.user_handle)
                    )
                    enrolled = select(StoredCredential.credential_id).where(StoredCredential.email == email).limit(1)
                    if connection.scalar(enrolled) is not None:
                        raise CredentialError("This account already has a credential")
                connection.execute(
                    insert(StoredCredential).values(
                        email=email,
                        credential_id=credential.id,
                        public_key=bytes(credential.public_key),
                        sign_count=sign_count,
                    )
                )
        except IntegrityError as exc:
            raise CredentialError("Credential already exists or account changed") from exc

    def replace_credential_for_user(
        self, email: str, *, credential: Credential, expected_credential_id: bytes, sign_count: int
    ) -> None:
        if not expected_credential_id or not credential.id or expected_credential_id == credential.id:
            raise CredentialError("A current and a different new credential ID are required")
        statement = (
            update(StoredCredential)
            .where(StoredCredential.email == email, StoredCredential.credential_id == expected_credential_id)
            .values(credential_id=credential.id, public_key=bytes(credential.public_key), sign_count=sign_count)
        )
        try:
            with self.engine.begin() as connection:
                if connection.execute(statement).rowcount != 1:
                    raise CredentialError("The current credential is no longer enrolled")
        except IntegrityError as exc:
            raise CredentialError("The replacement credential ID is already enrolled") from exc

    def _store_challenge(self, challenge: Challenge, *, account: ChallengeAccount, expires_at: datetime) -> None:
        try:
            with self.engine.begin() as connection:
                connection.execute(
                    insert(PendingChallenge).values(
                        value=challenge.value,
                        session_binding=challenge.session_binding,
                        purpose=challenge.purpose,
                        email=account.email,
                        credential_ids=sorted(key.hex() for key in account.credential_ids),
                        user_handle=account.user_handle,
                        require_user_verification=account.require_user_verification,
                        expires_at=expires_at.astimezone(timezone.utc).replace(tzinfo=None),
                    )
                )
        except IntegrityError as exc:
            raise ChallengeError("Could not create an independent challenge") from exc

    def purge_expired_challenges(self) -> int:
        """Delete expired challenge rows in one transaction and return the number removed.

        Call from a scheduled maintenance command. Ceremony operations enforce expiry
        independently of when this command runs.
        """
        statement = delete(PendingChallenge).where(PendingChallenge.expires_at <= _utc_now())
        with self.engine.begin() as connection:
            return connection.execute(statement).rowcount

    def get_challenge_account(self, challenge: Challenge) -> ChallengeAccount:
        with Session(self.engine) as session:
            attempt = session.scalars(select(PendingChallenge).where(_valid_challenge(challenge))).one_or_none()
            if attempt is None:
                raise ChallengeError("Invalid or expired challenge")
            return ChallengeAccount(
                attempt.email,
                credential_ids=frozenset(bytes.fromhex(key) for key in attempt.credential_ids),
                user_handle=attempt.user_handle,
                require_user_verification=attempt.require_user_verification,
            )

    def consume_challenge(self, challenge: Challenge, *, email: str) -> None:
        with self.engine.begin() as connection:
            _consume(challenge, email=email, connection=connection)

    def complete_assertion(self, challenge: Challenge, *, email: str, credential: Credential, sign_count: int) -> None:
        if challenge.purpose != "authentication" or not credential.id:
            raise ChallengeError("Invalid authentication attempt")
        counter = StoredCredential.sign_count
        statement = (
            update(StoredCredential)
            .where(
                StoredCredential.email == email,
                StoredCredential.credential_id == credential.id,
                StoredCredential.public_key == bytes(credential.public_key),
                counter == 0 if sign_count == 0 else counter < sign_count,
            )
            .values(sign_count=sign_count)
        )
        with self.engine.begin() as connection:
            _consume(challenge, email=email, connection=connection)
            if connection.execute(statement).rowcount != 1:
                raise CredentialError("Credential or signature counter is no longer valid")
