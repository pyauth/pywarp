import hashlib
import json
import os
import struct
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import skipUnless

import cbor2
import django
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings

if not settings.configured:
    os.environ["DJANGO_SETTINGS_MODULE"] = "django_settings"
django.setup()

from backend_contract import CeremonyBackendContract  # noqa: E402
from django.contrib.auth import get_user_model, login  # noqa: E402
from django.core.exceptions import ImproperlyConfigured  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.test import Client, TestCase, override_settings  # noqa: E402
from django.urls import include, path  # noqa: E402
from rest_framework.request import Request  # noqa: E402

from pywarp import Credential, CredentialError, RelyingPartyManager, VerifiedAssertion  # noqa: E402
from pywarp.backends import Challenge, ChallengeAccount  # noqa: E402
from pywarp.django.backend import DjangoBackend  # noqa: E402
from pywarp.django.models import Account, EnrolledCredential  # noqa: E402
from pywarp.django.views import ceremony_urls  # noqa: E402
from test import authentication_json, make_ec_credential, registration_json  # noqa: E402


def enrollment_email(request: Request) -> str:
    return str(request.user.get_username())


def sign_in(request: Request, *, assertion: VerifiedAssertion) -> None:
    login(request, get_user_model().objects.get(username=assertion["email"]))


backend = DjangoBackend()
rp = RelyingPartyManager(
    "Test", rp_id="example.org", credential_storage_backend=backend, require_user_verification=True
)
urlpatterns = [path("webauthn/", include(ceremony_urls(rp, enrollment_email=enrollment_email, on_verified=sign_in)))]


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

    def test_public_signup_requires_first_credential_policy(self) -> None:
        with self.assertRaisesRegex(ImproperlyConfigured, "new_accounts_only"):
            ceremony_urls(
                rp, enrollment_email=enrollment_email, on_verified=sign_in, signup_account=lambda email: nullcontext()
            )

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
        self.assertEqual(
            self.client.post(register, response, content_type="application/json").json(), {"registered": True}
        )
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
                user_handle=backend.get_user_handle(self.email),
            )

        self.assertEqual(
            self.client.post(authenticate, signed_assertion(0x01), content_type="application/json").status_code, 400
        )
        assertion = signed_assertion(0x05)
        self.assertEqual(public.post(authenticate, assertion, content_type="application/json").status_code, 400)
        verified = self.client.post(authenticate, assertion, content_type="application/json")
        self.assertEqual(verified.json()["email"], self.email)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(self.client.post(authenticate, assertion, content_type="application/json").status_code, 400)
        self.assertEqual(EnrolledCredential.objects.get().sign_count, 1)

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
        self.assertFalse(Account.objects.exists())


@skipUnless((Path(__file__).resolve().parents[1] / "examples/django/urls.py").is_file(), "Requires the Django example")
@override_settings(ROOT_URLCONF="examples.django.urls", PYWARP_RP_ID="example.org", PYWARP_ORIGIN="https://example.org")
class DjangoSignupDemoTests(TestCase):
    email = "signup@example.org"
    register = "/webauthn/register"

    def test_anonymous_signup_then_login_from_another_browser(self) -> None:
        competing = Client()

        def start(client: Client) -> str:
            response = client.post(self.register + "/options", {"email": self.email}, content_type="application/json")
            options = response.json()
            self.assertEqual(options["authenticatorSelection"]["residentKey"], "required")
            return str(options["challenge"])

        first = start(self.client)
        second = start(competing)
        self.assertFalse(get_user_model().objects.exists())
        self.assertEqual(
            self.client.post(self.register, {"email": self.email}, content_type="application/json").status_code, 400
        )
        self.assertFalse(get_user_model().objects.exists())
        key, private_key = make_ec_credential(b"winner")
        response = registration_response(first, key=key) | {"email": self.email}
        self.assertEqual(self.client.post(self.register, response, content_type="application/json").status_code, 200)
        user = get_user_model().objects.get(username=self.email)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.is_staff or user.is_superuser)
        other, _ = make_ec_credential(b"other")
        duplicate = registration_response(second, key=other) | {"email": self.email}
        self.assertEqual(competing.post(self.register, duplicate, content_type="application/json").status_code, 403)
        self.assertEqual(backend.get_credential_ids_for_user(self.email), [b"winner"])

        login_route = "/webauthn/authenticate"
        browser = Client()
        options = browser.post(login_route + "/options", {"email": self.email}, content_type="application/json").json()
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": options["challenge"], "origin": "https://example.org"}
        ).encode()
        data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 5, 1)
        assertion = authentication_json(
            b"winner",
            client_data=client_data,
            auth_data=data,
            signature=private_key.sign(data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())),
            user_handle=backend.get_user_handle(self.email),
        )
        self.assertEqual(browser.post(login_route, assertion, content_type="application/json").status_code, 200)
        self.assertEqual(browser.session["_auth_user_id"], str(user.pk))

    def test_signup_requires_csrf_and_refuses_preprovisioned_accounts(self) -> None:
        options = self.register + "/options"
        browser = Client(enforce_csrf_checks=True)
        self.assertEqual(browser.post(options, {"email": self.email}, content_type="application/json").status_code, 403)
        self.assertEqual(
            self.client.post(options, {"email": "invalid"}, content_type="application/json").status_code, 400
        )
        get_user_model().objects.create(username="existing", email=self.email)
        self.assertEqual(
            self.client.post(options, {"email": self.email}, content_type="application/json").status_code, 403
        )
        self.assertFalse(EnrolledCredential.objects.exists())


class DjangoBackendTests(CeremonyBackendContract, TestCase):
    backend = DjangoBackend()

    def test_initial_credential_claim(self) -> None:
        email = "initial@example.org"
        first, _ = make_ec_credential(b"first")
        other, _ = make_ec_credential(b"other")
        self.backend.add_initial_credential_for_user(email, credential=first, sign_count=0)
        with self.assertRaises(CredentialError):
            self.backend.add_initial_credential_for_user(email, credential=other, sign_count=0)
        self.assertEqual(self.backend.get_credential_ids_for_user(email), [b"first"])
        self.backend.add_credential_for_user(email, credential=other, sign_count=0)
        self.assertEqual(set(self.backend.get_credential_ids_for_user(email)), {b"first", b"other"})

    def test_purge_expired_challenges(self) -> None:
        account = ChallengeAccount("owner@example.org")
        pending = Challenge.for_session(b"a" * 32, session_id="first", purpose="registration")
        expired = Challenge.for_session(b"b" * 32, session_id="first", purpose="registration")
        now = datetime.now(timezone.utc)
        self.backend.save_challenge(pending, account=account, expires_at=now + timedelta(minutes=1))
        self.backend.save_challenge(expired, account=account, expires_at=now - timedelta(seconds=1))
        self.assertEqual(self.backend.purge_expired_challenges(), 1)
        self.assertEqual(self.backend.get_challenge_account(pending), account)

    def test_credential_rotation(self) -> None:
        email = "owner@example.org"
        first, _ = make_ec_credential(b"first")
        second, _ = make_ec_credential(b"second")
        assert first.id is not None and second.id is not None
        changed, _ = make_ec_credential(second.id)
        self.backend.add_credential_for_user(email, credential=first, sign_count=0)
        self.backend.add_credential_for_user(email, credential=second, sign_count=4)
        with self.assertRaises(CredentialError):
            self.backend.add_credential_for_user(email, credential=changed, sign_count=0)
        with self.assertRaises(CredentialError):
            self.backend.replace_credential_for_user(
                email, credential=second, expected_credential_id=first.id, sign_count=0
            )
        third, _ = make_ec_credential(b"third")
        self.backend.replace_credential_for_user(email, credential=third, expected_credential_id=first.id, sign_count=0)
        self.assertEqual(set(self.backend.get_credential_ids_for_user(email)), {second.id, third.id})
