import hashlib
import json
import os
import struct

import cbor2
import django
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings

if not settings.configured:
    os.environ["DJANGO_SETTINGS_MODULE"] = "django_settings"
django.setup()

from django.contrib.auth import get_user_model, login  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.test import Client, TestCase  # noqa: E402
from django.urls import include, path  # noqa: E402
from rest_framework.request import Request  # noqa: E402

from pywarp import Credential, CredentialIdentity, RelyingPartyManager  # noqa: E402
from pywarp.django import ceremony_urls  # noqa: E402
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json  # noqa: E402


def enrollment_email(request: Request) -> str:
    return str(request.user.get_username())


def sign_in(request: Request, *, identity: CredentialIdentity) -> None:
    login(request, get_user_model().objects.get(username=identity["email"]))


rp = RelyingPartyManager(
    "Test", rp_id="example.org", credential_storage_backend=MemoryBackend(), require_user_verification=True
)
urlpatterns = [path("webauthn/", include(ceremony_urls(rp, enrollment_email=enrollment_email, on_sign_in=sign_in)))]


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
        user = get_user_model().objects.create(username=self.email)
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

    def test_anonymous_csrf_and_email_validation(self) -> None:
        route = "/webauthn/authenticate/options"
        client = Client(enforce_csrf_checks=True)
        self.assertEqual(client.post(route, {"email": self.email}, content_type="application/json").status_code, 403)
        self.assertEqual(
            self.client.post(route, {"email": "invalid"}, content_type="application/json").status_code, 400
        )
        self.assertEqual(
            self.client.post(route, {"email": self.email}, content_type="application/json").status_code, 200
        )
        self.assertFalse(self.backend.user_handles)
