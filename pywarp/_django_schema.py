"""OpenAPI descriptions for the Django REST Framework ceremony views."""

from typing import Any

from rest_framework import serializers
from rest_framework.schemas.openapi import AutoSchema

from .rp import AuthenticationOptions, CredentialIdentity, RegistrationOptions


class WebAuthnRegistrationRequest(serializers.Serializer[dict[str, object]]):
    """Enrollment is authorized by the application. The browser can send an empty object."""


class WebAuthnAuthenticationRequest(serializers.Serializer[dict[str, str]]):
    email = serializers.EmailField(max_length=254)


class _Credential(serializers.Serializer[dict[str, object]]):
    type = serializers.ChoiceField(choices=["public-key"])
    id = serializers.CharField()
    rawId = serializers.CharField()
    clientExtensionResults = serializers.DictField(required=False)
    authenticatorAttachment = serializers.CharField(required=False, allow_null=True)


class _AttestationResponse(serializers.Serializer[dict[str, str]]):
    clientDataJSON = serializers.CharField()
    attestationObject = serializers.CharField()


class _AssertionResponse(serializers.Serializer[dict[str, str | None]]):
    clientDataJSON = serializers.CharField()
    authenticatorData = serializers.CharField()
    signature = serializers.CharField()
    userHandle = serializers.CharField(required=False, allow_null=True)


class WebAuthnRegistrationCredential(_Credential):
    response = _AttestationResponse()


class WebAuthnAuthenticationCredential(_Credential):
    response = _AssertionResponse()


class WebAuthnCredentialIdentity(serializers.Serializer[CredentialIdentity]):
    email = serializers.CharField()
    user_handle = serializers.CharField()
    credential_id = serializers.CharField()
    public_key_algorithm = serializers.IntegerField()


class _NamedEntity(serializers.Serializer[dict[str, str]]):
    name = serializers.CharField()
    id = serializers.CharField()


class _User(_NamedEntity):
    displayName = serializers.CharField()


class _CredentialParameter(serializers.Serializer[dict[str, object]]):
    type = serializers.ChoiceField(choices=["public-key"])
    alg = serializers.IntegerField()


class _CredentialDescriptor(serializers.Serializer[dict[str, str]]):
    type = serializers.ChoiceField(choices=["public-key"])
    id = serializers.CharField()


class _AuthenticatorSelection(serializers.Serializer[dict[str, str]]):
    residentKey = serializers.ChoiceField(choices=["preferred"])
    userVerification = serializers.ChoiceField(choices=["required"], required=False)


class WebAuthnRegistrationOptions(serializers.Serializer[RegistrationOptions]):
    challenge = serializers.CharField()
    rp = _NamedEntity()
    user = _User()
    pubKeyCredParams = _CredentialParameter(many=True)
    timeout = serializers.IntegerField()
    excludeCredentials = _CredentialDescriptor(many=True)
    authenticatorSelection = _AuthenticatorSelection()
    attestation = serializers.ChoiceField(choices=["none", "direct"])
    extensions = serializers.DictField(required=False)


class WebAuthnAuthenticationOptions(serializers.Serializer[AuthenticationOptions]):
    challenge = serializers.CharField()
    rpId = serializers.CharField()
    timeout = serializers.IntegerField()
    allowCredentials = _CredentialDescriptor(many=True, required=False)
    userVerification = serializers.ChoiceField(choices=["required"], required=False)
    extensions = serializers.DictField(required=False)


class _CeremonySchema(AutoSchema):
    """Describe each browser payload independently of the relying party's verification."""

    def __init__(
        self,
        operation: str,
        *,
        request: type[serializers.Serializer[Any]],
        response: type[serializers.Serializer[Any]],
    ) -> None:
        super().__init__(operation_id_base=operation, tags=["WebAuthn"])
        self.request_serializer = request
        self.response_serializer = response

    def get_request_serializer(self, path: str, method: str) -> serializers.Serializer[Any]:
        return self.request_serializer()

    def get_response_serializer(self, path: str, method: str) -> serializers.Serializer[Any]:
        return self.response_serializer()

    def get_responses(self, path: str, method: str) -> dict[str, object]:
        responses = super().get_responses(path, method=method)
        if method == "POST":
            responses["200"] = responses.pop("201")
        return responses
