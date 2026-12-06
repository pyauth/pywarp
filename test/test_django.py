import hashlib
import json
import os
import struct
from unittest.mock import patch

import cbor2
import django
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings

if not settings.configured:
    os.environ["DJANGO_SETTINGS_MODULE"] = "django_settings"
django.setup()

from django.contrib.auth.models import User  # noqa: E402
from django.contrib.sessions.backends.db import SessionStore  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.http import HttpRequest  # noqa: E402
from django.middleware.csrf import get_token  # noqa: E402
from django.test import Client, RequestFactory, TestCase  # noqa: E402
from django.urls import include, path, resolve, reverse  # noqa: E402

from pywarp import Credential, CredentialIdentity, RelyingPartyManager  # noqa: E402
from pywarp.django import ceremony_urls  # noqa: E402
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json  # noqa: E402

rp = RelyingPartyManager(
    "Test", rp_id="example.org", credential_storage_backend=MemoryBackend(), require_user_verification=True
)
urlpatterns = [path("webauthn/", include(ceremony_urls(rp)))]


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


def csrf_request(route: str, *, data: dict[str, object]) -> HttpRequest:
    request = RequestFactory().post(route, data, content_type="application/json")
    request.META["HTTP_X_CSRFTOKEN"] = get_token(request)
    request.COOKIES[settings.CSRF_COOKIE_NAME] = request.META["CSRF_COOKIE"]
    request.session = SessionStore()
    return request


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
        self.assertEqual(public.post(register + "/options", {}, content_type="application/json").status_code, 403)
        user = User.objects.create(username="owner", email=self.email)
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

    def test_registration_uses_the_signed_in_account_without_querying_users(self) -> None:
        owner = User.objects.create(username="owner", email=self.email)
        other = User.objects.create(username="other", email="other@example.org")
        start = reverse("pywarp-start-registration")
        finish = reverse("pywarp-finish-registration")
        request = csrf_request(start, data={"email": other.email})
        request.user = owner
        with self.assertNumQueries(0):
            options = json.loads(resolve(start).func(request).content)
        self.assertEqual(options["user"]["name"], owner.email)
        key, _ = make_ec_credential(b"signed-in-owner")
        credential = registration_response(options["challenge"], key=key)
        complete = csrf_request(finish, data=credential)
        complete.session = request.session
        complete.user = other
        with self.assertNumQueries(0):
            self.assertEqual(resolve(finish).func(complete).status_code, 400)
        self.assertEqual(self.backend.get_credential_ids_for_user(other.email), [])
        complete.user = owner
        with self.assertNumQueries(0):
            registered = resolve(finish).func(complete)
        self.assertEqual(json.loads(registered.content)["email"], owner.email)

    def test_registration_requires_an_authenticated_account_with_email(self) -> None:
        payload = {"email": self.email}
        for route in (reverse("pywarp-start-registration"), reverse("pywarp-finish-registration")):
            self.assertEqual(self.client.post(route, payload, content_type="application/json").status_code, 403)
        self.client.force_login(User.objects.create(username="no-email"))
        for route in (reverse("pywarp-start-registration"), reverse("pywarp-finish-registration")):
            self.assertEqual(self.client.post(route, payload, content_type="application/json").status_code, 403)

    def test_sign_in_queries_the_user_only_after_verification(self) -> None:
        owner = User.objects.create(username="owner", email=self.email)
        route = reverse("pywarp-finish-authentication")
        request = csrf_request(route, data={})
        view = resolve(route).func
        with self.assertNumQueries(0):
            self.assertEqual(view(request).status_code, 400)
        with (
            patch.object(rp, "finish_authentication", return_value=verified_identity(self.email)),
            patch("pywarp.django.login", autospec=True) as login,
            self.assertNumQueries(1),
        ):
            self.assertEqual(view(request).status_code, 200)
        login.assert_called_once_with(request, owner)

    def test_sign_in_requires_a_single_active_owner_of_the_verified_email(self) -> None:
        route = reverse("pywarp-finish-authentication")
        for case, active_flags in (
            ("missing", ()),
            ("inactive", (False,)),
            ("ambiguous", (True, True)),
            ("mixed", (True, False)),
        ):
            with self.subTest(case=case):
                email = f"{case}@example.org"
                for number, active in enumerate(active_flags):
                    User.objects.create(username=f"{case}-{number}", email=email, is_active=active)
                with patch.object(rp, "finish_authentication", return_value=verified_identity(email)) as verify:
                    denied = self.client.post(route, {}, content_type="application/json")
                verify.assert_called_once()
                self.assertEqual(denied.status_code, 403)
                self.assertNotIn("_auth_user_id", self.client.session)

    def test_routes_require_post(self) -> None:
        for name, route in (
            ("start-registration", "register/options"),
            ("finish-registration", "register"),
            ("start-authentication", "authenticate/options"),
            ("finish-authentication", "authenticate"),
        ):
            with self.subTest(name=name):
                self.assertEqual(reverse(f"pywarp-{name}"), f"/webauthn/{route}")
                response = self.client.get(f"/webauthn/{route}")
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response["Allow"], "POST")

    def test_anonymous_sign_in_requires_csrf(self) -> None:
        client = Client(enforce_csrf_checks=True)
        route = reverse("pywarp-start-authentication")
        payload: dict[str, object] = {"email": self.email}
        rejected = client.post(route, payload, content_type="application/json")
        self.assertEqual(rejected.status_code, 403)
        finish = reverse("pywarp-finish-authentication")
        self.assertEqual(client.post(finish, {}, content_type="application/json").status_code, 403)
        request = csrf_request(route, data=payload)
        client.cookies[settings.CSRF_COOKIE_NAME] = request.COOKIES[settings.CSRF_COOKIE_NAME]
        accepted = client.post(
            route, payload, content_type="application/json", HTTP_X_CSRFTOKEN=request.META["HTTP_X_CSRFTOKEN"]
        )
        self.assertEqual(accepted.status_code, 200)
        self.assertIn("no-store", accepted["Cache-Control"])

    def test_authentication_options_validate_the_request(self) -> None:
        route = reverse("pywarp-start-authentication")
        for data in (b"{", b"[]", b"{}", b'{"email":"invalid"}'):
            with self.subTest(data=data):
                response = self.client.post(route, data, content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertIn("detail", response.json())
        self.assertEqual(self.client.post(route, b"email=x", content_type="text/plain").status_code, 415)
        self.assertEqual(
            self.client.post(route, {"email": self.email}, content_type="application/json").status_code, 200
        )
        self.assertFalse(self.backend.user_handles)
