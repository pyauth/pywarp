from .credentials import Credential
from .exceptions import VerificationError


class CredentialStorageBackend:
    def __init__(self) -> None:
        raise NotImplementedError(
            "Implementers should subclass CredentialStorageBackend and pass the subclass instance"
            " when instantiating RelyingPartyManager."
        )

    def get_credential_by_email(self, email: str) -> Credential:
        raise NotImplementedError()

    def save_credential_for_user(self, email: str, credential: Credential) -> None:
        raise NotImplementedError()

    def save_challenge_for_user(self, email: str, challenge: bytes, type: str) -> None:
        raise NotImplementedError()

    def get_challenge_for_user(self, email: str, type: str) -> bytes | None:
        raise NotImplementedError()


class DynamoBackend(CredentialStorageBackend):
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

        self.UserModel = UserModel
        self.UserModel.create_table(read_capacity_units=1, write_capacity_units=1, wait=True)

    def upsert(self, email: str, **values: bytes | None) -> None:
        try:
            user = self.UserModel.get(email)
            attributes = self.UserModel.get_attributes()
            user.update(actions=[attributes[k].set(v) for k, v in values.items()])
        except self.UserModel.DoesNotExist:
            user = self.UserModel(email)
            for k, v in values.items():
                setattr(user, k, v)
            user.save()

    def get_credential_by_email(self, email: str) -> Credential:
        user = self.UserModel.get(email)
        return Credential(credential_id=user.credential_id, credential_public_key=user.credential_public_key)

    def save_credential_for_user(self, email: str, credential: Credential) -> None:
        self.upsert(email, credential_id=credential.id, credential_public_key=bytes(credential.public_key))

    def save_challenge_for_user(self, email: str, challenge: bytes, type: str) -> None:
        if type not in {"registration", "authentication"}:
            raise VerificationError("Unknown challenge type")
        self.upsert(email, **{type + "_challenge": challenge})

    def get_challenge_for_user(self, email: str, type: str) -> bytes | None:
        if type not in {"registration", "authentication"}:
            raise VerificationError("Unknown challenge type")
        user = self.UserModel.get(email)
        return user.registration_challenge if type == "registration" else user.authentication_challenge
