import hashlib
import json
import os
import struct
from base64 import b64encode
from unittest.mock import patch

import cbor2
import django
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings

if not settings.configured:
    os.environ["DJANGO_SETTINGS_MODULE"] = "django_settings"
django.setup()

from django.contrib.auth import get_user_model  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.middleware.csrf import get_token  # noqa: E402
from django.test import Client, RequestFactory, TestCase  # noqa: E402
from django.urls import include, path, reverse  # noqa: E402
from rest_framework.authentication import BasicAuthentication, SessionAuthentication  # noqa: E402
from rest_framework.permissions import IsAdminUser  # noqa: E402
from rest_framework.schemas.openapi import SchemaGenerator  # noqa: E402

from pywarp import AuthenticationOptions, Credential, CredentialIdentity, RegistrationOptions, RelyingPartyManager  # noqa: E402
from pywarp.django import StartAuthenticationView, ceremony_urls  # noqa: E402
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json  # noqa: E402

rp = RelyingPartyManager(
    "Test", rp_id="example.org", credential_storage_backend=MemoryBackend(), require_user_verification=True
)
ceremonies = ceremony_urls(rp)


class StaffAuthenticationView(StartAuthenticationView):
    authentication_classes = [BasicAuthentication, SessionAuthentication]
    permission_classes = [IsAdminUser]


urlpatterns = [
    path("webauthn/", include(ceremonies)),
    path("staff/sign-in/options", StaffAuthenticationView.as_view(manager=rp), name="staff-authentication"),
]


def setUpModule() -> None:
    if settings.DATABASES["default"]["NAME"] != ":memory:":
        raise RuntimeError("Django integration tests require their in-memory test database.")
    call_command("migrate", verbosity=0)


def registration_response(challenge: str, *, key: Credential) -> dict[str, object]:
    assert key.id is not None
    rp_hash = hashlib.sha256(b"example.org").digest()
    data = struct.pack(">32sBI16sH", rp_hash, 0x45, 0, bytes(16), len(key.id)) + key.id + bytes(key.public_key)
    return registration_json(
        key.id,
        client_data=json.dumps(
            {"type": "webauthn.create", "origin": "https://example.org", "challenge": challenge}
        ).encode(),
        attestation=cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}}),
    )


def verified_identity(email: str) -> CredentialIdentity:
    return {"email": email, "user_handle": "dXNlcg", "credential_id": "a2V5", "public_key_algorithm": -7}


class DjangoIntegrationTests(TestCase):
    email = "owner@example.org"

    def setUp(self) -> None:
        self.backend = MemoryBackend()
        rp.storage_backend = self.backend

    def test_browser_registration_and_login(self) -> None:
        register = "/webauthn/register"
        authenticate = "/webauthn/authenticate"
        public = Client()
        self.assertEqual(public.post(register + "/options").status_code, 403)
        user = get_user_model().objects.create(username="owner", email=self.email)
        self.client.force_login(user)
        options = self.client.post(
            register + "/options", {"email": "other@example.org"}, content_type="application/json"
        )
        registration = options.json()
        self.assertEqual(registration["user"]["name"], self.email)
        self.assertEqual(registration["authenticatorSelection"]["userVerification"], "required")
        key_id = b"test-credential"
        key, private_key = make_ec_credential(key_id)
        rp_hash = hashlib.sha256(b"example.org").digest()
        response = registration_response(registration["challenge"], key=key)
        identity = {
            "email": self.email,
            "user_handle": registration["user"]["id"],
            "credential_id": response["id"],
            "public_key_algorithm": -7,
        }
        self.assertEqual(self.client.post(register, response, content_type="application/json").json(), identity)
        self.assertEqual(self.client.post(register, response, content_type="application/json").status_code, 400)
        self.client.logout()
        options = self.client.post(authenticate + "/options", {"email": self.email}, content_type="application/json")
        self.assertNotIn("allowCredentials", options.json())
        self.assertEqual(options.json()["userVerification"], "required")
        client_data = json.dumps(
            {"type": "webauthn.get", "origin": "https://example.org", "challenge": options.json()["challenge"]}
        ).encode()

        def signed_assertion(flags: int) -> dict[str, object]:
            auth_data = struct.pack(">32sBI", rp_hash, flags, 1)
            return authentication_json(
                key_id,
                client_data=client_data,
                auth_data=auth_data,
                signature=private_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())),
                user_handle=self.backend.get_or_create_user_handle(self.email),
            )

        self.assertEqual(
            self.client.post(authenticate, signed_assertion(0x01), content_type="application/json").status_code, 400
        )
        assertion = signed_assertion(0x05)
        self.assertEqual(public.post(authenticate, assertion, content_type="application/json").status_code, 400)
        verified = self.client.post(authenticate, assertion, content_type="application/json")
        self.assertEqual(verified.json(), identity)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(self.client.post(authenticate, assertion, content_type="application/json").status_code, 400)
        self.assertEqual(self.backend.sign_counts[self.email, key_id], 1)

    def test_enrollment_requires_a_unique_email_on_both_requests(self) -> None:
        user = get_user_model().objects.create(username="enrolling-owner")
        self.client.force_login(user)
        start = reverse("pywarp-start-registration")
        finish = reverse("pywarp-finish-registration")
        for route in (start, finish):
            with self.subTest(missing_email=route):
                rejected = self.client.post(route, {"email": self.email}, content_type="application/json")
                self.assertEqual(rejected.status_code, 403)
        user.email = self.email
        user.save(update_fields=["email"])
        started = self.client.post(start, {}, content_type="application/json")
        self.assertEqual(started.status_code, 200)
        key, _ = make_ec_credential(b"ambiguous-owner")
        credential = registration_response(started.json()["challenge"], key=key)
        get_user_model().objects.create(username="second-owner", email=self.email)
        for route, payload in ((start, {}), (finish, credential)):
            with self.subTest(duplicate_email=route):
                rejected = self.client.post(route, payload, content_type="application/json")
                self.assertEqual(rejected.status_code, 403)
        self.assertEqual(self.backend.get_credential_ids_for_user(self.email), [])

    def test_sign_in_requires_a_single_active_owner_of_the_verified_email(self) -> None:
        route = reverse("pywarp-finish-authentication")
        for case, active_flags in (("missing", ()), ("inactive", (False,)), ("ambiguous", (True, True))):
            with self.subTest(case=case):
                email = f"{case}@example.org"
                for number, active in enumerate(active_flags):
                    get_user_model().objects.create(username=f"{case}-{number}", email=email, is_active=active)
                with patch.object(rp, "finish_authentication", return_value=verified_identity(email)) as verify:
                    denied = self.client.post(route, {}, content_type="application/json")
                verify.assert_called_once()
                self.assertEqual(denied.status_code, 403)
                self.assertNotIn("_auth_user_id", self.client.session)

    def test_configured_email_field_is_used_for_enrollment_and_login(self) -> None:
        user_model = get_user_model()
        user = user_model.objects.create(username="owner", email="other@example.org", first_name=self.email)
        with patch.object(user_model, "EMAIL_FIELD", "first_name"):
            self.client.force_login(user)
            options = self.client.post(reverse("pywarp-start-registration"), {}, content_type="application/json")
            self.assertEqual(options.json()["user"]["name"], self.email)
            self.client.logout()
            with patch.object(rp, "finish_authentication", return_value=verified_identity(self.email)):
                verified = self.client.post(
                    reverse("pywarp-finish-authentication"), {}, content_type="application/json"
                )
            self.assertEqual(verified.status_code, 200)
            self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))

    def test_named_routes_and_openapi_contracts(self) -> None:
        api = SchemaGenerator(title="WebAuthn", patterns=ceremonies).get_schema(public=True)
        assert api is not None
        components = api["components"]["schemas"]
        endpoints = [
            ("start-registration", "register/options", "WebAuthnRegistrationRequest", "WebAuthnRegistrationOptions"),
            ("finish-registration", "register", "WebAuthnRegistrationCredential", "WebAuthnCredentialIdentity"),
            (
                "start-authentication",
                "authenticate/options",
                "WebAuthnAuthenticationRequest",
                "WebAuthnAuthenticationOptions",
            ),
            ("finish-authentication", "authenticate", "WebAuthnAuthenticationCredential", "WebAuthnCredentialIdentity"),
        ]
        ids = set()
        for name, route, request_schema, response_schema in endpoints:
            with self.subTest(name=name):
                self.assertEqual(reverse(f"pywarp-{name}"), f"/webauthn/{route}")
                operation = api["paths"][f"/{route}"]["post"]
                ids.add(operation["operationId"])
                request = operation["requestBody"]["content"]["application/json"]["schema"]
                self.assertEqual(request["$ref"], f"#/components/schemas/{request_schema}")
                self.assertEqual(set(operation["responses"]), {"200"})
                response = operation["responses"]["200"]["content"]["application/json"]["schema"]
                self.assertEqual(response["$ref"], f"#/components/schemas/{response_schema}")
        self.assertEqual(len(ids), len(endpoints))
        self.assertFalse(components["WebAuthnRegistrationRequest"].get("required"))
        self.assertEqual(components["WebAuthnAuthenticationRequest"]["required"], ["email"])
        for credential, response_fields in [
            ("WebAuthnRegistrationCredential", {"clientDataJSON", "attestationObject"}),
            ("WebAuthnAuthenticationCredential", {"clientDataJSON", "authenticatorData", "signature"}),
        ]:
            self.assertEqual(set(components[credential]["required"]), {"type", "id", "rawId", "response"})
            self.assertEqual(set(components[credential]["properties"]["response"]["required"]), response_fields)
        for result_type in (RegistrationOptions, AuthenticationOptions, CredentialIdentity):
            component = components[f"WebAuthn{result_type.__name__}"]
            self.assertEqual(set(component["properties"]), set(result_type.__annotations__))
            self.assertEqual(set(component["required"]), result_type.__required_keys__)

    def test_individually_mounted_view_honors_host_permissions(self) -> None:
        route = reverse("staff-authentication")
        payload = {"email": self.email}
        anonymous = self.client.post(route, payload, content_type="application/json")
        self.assertEqual(anonymous.status_code, 401)
        self.assertIn("Basic", anonymous["WWW-Authenticate"])
        user = get_user_model().objects.create(username=self.email)
        self.client.force_login(user)
        self.assertEqual(self.client.post(route, payload, content_type="application/json").status_code, 403)
        user.is_staff = True
        user.save()
        response = self.client.post(route, payload, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.assertIn("challenge", response.json())
        self.assertIn("no-store", response["Cache-Control"])

    def test_non_session_authentication_requires_csrf(self) -> None:
        route = reverse("staff-authentication")
        password = "staff-password"
        get_user_model().objects.create_user(username=self.email, password=password, is_staff=True)
        auth = "Basic " + b64encode(f"{self.email}:{password}".encode()).decode()
        client = Client(enforce_csrf_checks=True)
        payload = {"email": self.email}
        response = client.post(route, payload, content_type="application/json", HTTP_AUTHORIZATION=auth)
        self.assertEqual(response.status_code, 403)
        self.assertIn("CSRF", response.json()["detail"])
        request = RequestFactory().get(route)
        token = get_token(request)
        client.cookies[settings.CSRF_COOKIE_NAME] = request.META["CSRF_COOKIE"]
        accepted = client.post(
            route, payload, content_type="application/json", HTTP_AUTHORIZATION=auth, HTTP_X_CSRFTOKEN=token
        )
        self.assertEqual(accepted.status_code, 200)

    def test_anonymous_csrf_and_email_validation(self) -> None:
        route = "/webauthn/authenticate/options"
        client = Client(enforce_csrf_checks=True)
        rejected = client.post(route, {"email": self.email}, content_type="application/json")
        self.assertEqual(rejected.status_code, 403)
        self.assertIn("CSRF", rejected.json()["detail"])
        self.assertEqual(
            self.client.post(route, {"email": "invalid"}, content_type="application/json").status_code, 400
        )
        self.assertEqual(
            self.client.post(route, {"email": self.email}, content_type="application/json").status_code, 200
        )
        self.assertFalse(self.backend.user_handles)
