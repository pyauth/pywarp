import hashlib
import json
import struct
from datetime import datetime, timedelta, timezone

from backend_contract import RemovableCredentialBackendContract
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from test_django import registration_response, setUpModule

# Import the example models after the shared test module initializes Django.
# isort: split
from passkeys.backend import DjangoBackend
from passkeys.models import EnrolledCredential

from pywarp import CredentialError
from pywarp.backends import AccountSnapshot, Challenge
from pywarp.util import b64url_encode
from test import authentication_json, make_ec_credential


@override_settings(ROOT_URLCONF="urls", PYWARP_RP_ID="example.org", PYWARP_ORIGIN="https://example.org")
class DjangoSignupDemoTests(TestCase):
    email = "signup@example.org"
    register = "/webauthn/register"

    def test_anonymous_signup_then_login_from_another_browser(self) -> None:
        competing = Client()

        def start(client: Client) -> str:
            response = client.post(self.register + "/options", {"email": self.email}, content_type="application/json")
            options = response.json()
            self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
            self.assertEqual(options["authenticatorSelection"]["residentKey"], "preferred")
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
        registered = self.client.post(self.register, response, content_type="application/json")
        identity = {
            "email": self.email,
            "user_handle": b64url_encode(DjangoBackend().get_or_create_user_handle(self.email)),
            "credential_id": response["id"],
            "public_key_algorithm": -7,
        }
        self.assertEqual(registered.json(), identity)
        user = get_user_model().objects.get(username=self.email)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.is_staff or user.is_superuser)
        other, _ = make_ec_credential(b"other")
        duplicate = registration_response(second, key=other) | {"email": self.email}
        for route, body in [(self.register, duplicate), (self.register + "/options", {"email": self.email})]:
            denied = competing.post(route, body, content_type="application/json")
            self.assertEqual(denied.status_code, 409)
            self.assertIn("already registered", denied.json()["detail"])
        self.assertEqual(DjangoBackend().get_credential_ids_for_user(self.email), [b"winner"])

        login_route = "/webauthn/authenticate"
        browser = Client()
        options = browser.post(login_route + "/options", {"email": self.email}, content_type="application/json").json()
        self.assertEqual(options["allowCredentials"], [{"type": "public-key", "id": "d2lubmVy"}])
        self.assertEqual(options["userVerification"], "required")
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": options["challenge"], "origin": "https://example.org"}
        ).encode()
        data = struct.pack(">32sBI", hashlib.sha256(b"example.org").digest(), 5, 1)
        assertion = authentication_json(
            b"winner",
            client_data=client_data,
            auth_data=data,
            signature=private_key.sign(data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())),
        )
        authenticated = browser.post(login_route, assertion, content_type="application/json")
        self.assertEqual(authenticated.json(), identity)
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
            self.client.post(options, {"email": self.email}, content_type="application/json").status_code, 409
        )
        self.assertFalse(EnrolledCredential.objects.exists())


class DjangoBackendTests(RemovableCredentialBackendContract, TestCase):
    backend = DjangoBackend()

    def test_purge_expired_challenges(self) -> None:
        account = AccountSnapshot("owner@example.org")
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
