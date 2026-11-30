import hashlib
import json
import os
import struct
from datetime import datetime, timedelta, timezone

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

from pywarp import ChallengeError, CredentialError, RelyingPartyManager, VerifiedAssertion  # noqa: E402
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
rp = RelyingPartyManager("Test", rp_id="example.org", credential_storage_backend=backend)
urlpatterns = [path("webauthn/", include(ceremony_urls(rp, enrollment_email=enrollment_email, on_verified=sign_in)))]


def setUpModule() -> None:
    if settings.DATABASES["default"]["NAME"] != ":memory:":
        raise RuntimeError("Django integration tests require their in-memory test database.")
    call_command("migrate", verbosity=0)


class DjangoIntegrationTests(TestCase):
    email = "owner@example.org"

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
        key_id = b"test-credential"
        key, private_key = make_ec_credential(key_id)
        rp_hash = hashlib.sha256(b"example.org").digest()
        auth_data = struct.pack(">32sBI16sH", rp_hash, 0x41, 0, bytes(16), len(key_id)) + key_id + bytes(key.public_key)
        response = registration_json(
            key_id,
            client_data=json.dumps(
                {"type": "webauthn.create", "origin": "https://example.org", "challenge": registration["challenge"]}
            ).encode(),
            attestation=cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}}),
        )
        self.assertEqual(
            self.client.post(register, response, content_type="application/json").json(), {"registered": True}
        )
        self.assertEqual(self.client.post(register, response, content_type="application/json").status_code, 400)
        self.client.logout()
        options = self.client.post(authenticate + "/options", {"email": self.email}, content_type="application/json")
        self.assertNotIn("allowCredentials", options.json())
        client_data = json.dumps(
            {"type": "webauthn.get", "origin": "https://example.org", "challenge": options.json()["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI", rp_hash, 1, 1)
        signed = auth_data + hashlib.sha256(client_data).digest()
        assertion = authentication_json(
            key_id,
            client_data=client_data,
            auth_data=auth_data,
            signature=private_key.sign(signed, ec.ECDSA(hashes.SHA256())),
            user_handle=backend.get_user_handle(self.email),
        )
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

    def test_challenge_scope_collisions_and_expiry(self) -> None:
        account = ChallengeAccount(self.email, credential_ids=frozenset({b"id"}), user_handle=b"handle")
        challenge = Challenge.for_session(b"a" * 32, session_id="first", purpose="registration")
        now = datetime.now(timezone.utc)
        backend.save_challenge(challenge, account=account, expires_at=now + timedelta(minutes=1))
        with self.assertRaises(ChallengeError):
            backend.save_challenge(challenge, account=ChallengeAccount("other@example.org"), expires_at=now)
        for mismatch in (
            Challenge.for_session(challenge.value, session_id="first", purpose="authentication"),
            Challenge.for_session(challenge.value, session_id="second", purpose="registration"),
        ):
            with self.assertRaises(ChallengeError):
                backend.consume_challenge(mismatch, email=self.email)
        with self.assertRaises(ChallengeError):
            backend.consume_challenge(challenge, email="other@example.org")
        self.assertEqual(backend.get_challenge_account(challenge), account)
        backend.consume_challenge(challenge, email=self.email)
        backend.save_challenge(challenge, account=account, expires_at=now - timedelta(seconds=1))
        with self.assertRaises(ChallengeError):
            backend.consume_challenge(challenge, email=self.email)
        with self.assertRaises(ChallengeError):
            backend.get_challenge_account(challenge)
        self.assertEqual(backend.purge_expired_challenges(), 1)

    def test_rotation_counter_and_challenge_rollback(self) -> None:
        first, _ = make_ec_credential(b"first")
        second, _ = make_ec_credential(b"second")
        assert first.id is not None and second.id is not None
        changed, _ = make_ec_credential(second.id)
        backend.add_credential_for_user(self.email, credential=first, sign_count=0)
        backend.add_credential_for_user(self.email, credential=second, sign_count=4)
        with self.assertRaises(CredentialError):
            backend.add_credential_for_user(self.email, credential=changed, sign_count=0)
        with self.assertRaises(CredentialError):
            backend.replace_credential_for_user(
                self.email, credential=second, expected_credential_id=first.id, sign_count=0
            )
        account = backend.get_authentication_account(self.email)
        self.assertEqual(account.credential_ids, frozenset({first.id, second.id}))
        challenge = Challenge.for_session(b"b" * 32, session_id="first", purpose="authentication")
        backend.save_challenge(challenge, account=account, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1))
        for key, count in [(second, 4), (second, 0), (changed, 5)]:
            with self.assertRaises(CredentialError):
                backend.complete_assertion(challenge, email=self.email, credential=key, sign_count=count)
            self.assertEqual(backend.get_challenge_account(challenge), account)
        backend.complete_assertion(challenge, email=self.email, credential=second, sign_count=5)
        with self.assertRaises(ChallengeError):
            backend.complete_assertion(challenge, email=self.email, credential=second, sign_count=6)
        third, _ = make_ec_credential(b"third")
        backend.replace_credential_for_user(self.email, credential=third, expected_credential_id=first.id, sign_count=0)
        self.assertEqual(set(backend.get_credential_ids_for_user(self.email)), {second.id, third.id})
