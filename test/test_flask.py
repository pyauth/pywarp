import hashlib
import json
import os
import struct
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Flask, session
from flask.cli import ScriptInfo
from flask.testing import FlaskClient
from werkzeug.exceptions import TooManyRequests

from pywarp import CredentialIdentity, RelyingPartyManager
from pywarp.flask import create_blueprint
from pywarp.util import b64url_encode
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json


class TestFlaskBlueprint(unittest.TestCase):
    account = "owner@example.org"

    def setUp(self) -> None:
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY="test-key")

        def enrollment_email() -> str | None:
            email = session.get("authorized_account")
            return email if isinstance(email, str) else None

        def sign_in(identity: CredentialIdentity) -> None:
            session["logged_in"] = identity["email"]

        rp = RelyingPartyManager("Flask test", rp_id="example.org", credential_storage_backend=MemoryBackend())
        self.app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_sign_in=sign_in))
        self.client = self.app.test_client()

    def test_routes_reject_untrusted_enrollment_and_invalid_input(self) -> None:
        for route in ("register/options", "register"):
            response = self.client.post("/webauthn/" + route, json={"email": self.account})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.get_json(), {"error": "Credential enrollment requires authorization"})
        path = "/webauthn/authenticate/options"
        invalid_payloads: tuple[object, ...] = ({}, {"email": 1}, {"email": "a" * 321}, [])
        for invalid in invalid_payloads:
            with self.subTest(invalid=invalid):
                response = self.client.post(path, json=invalid)
                self.assertEqual(response.status_code, 400)
                self.assertIsInstance(response.get_json()["error"], str)
        malformed = self.client.post(path, data="{", content_type="application/json")
        self.assertEqual(malformed.status_code, 400)
        self.assertIsInstance(malformed.get_json()["error"], str)
        wrong_media_type = self.client.post(path, data={"email": self.account})
        self.assertEqual(wrong_media_type.status_code, 415)
        self.assertIsInstance(wrong_media_type.get_json()["error"], str)

    def test_http_error_preserves_headers_and_only_formats_blueprint_requests(self) -> None:
        @self.app.before_request
        def rate_limit() -> None:
            raise TooManyRequests(retry_after=30)

        limited = self.client.post("/webauthn/register/options", json={})
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers["Retry-After"], "30")
        self.assertIsInstance(limited.get_json()["error"], str)
        outside = self.client.get("/elsewhere")
        self.assertEqual(outside.status_code, 429)
        self.assertEqual(outside.mimetype, "text/html")

    def test_browser_ceremonies(self) -> None:
        vector = json.loads((Path(__file__).parent / "fixtures/webauthn-3.json").read_text())["vectors"][0]
        raw_id = bytes.fromhex(vector["credentialId"])
        registration = vector["registration"]
        with self.client.session_transaction() as saved:
            saved["authorized_account"] = self.account
        with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(registration["challenge"])):
            options = self.client.post("/webauthn/register/options", json={"email": "other@example.org"})
        self.assertEqual(options.get_json()["user"]["name"], self.account)
        credential = registration_json(
            raw_id,
            client_data=bytes.fromhex(registration["clientDataJSON"]),
            attestation=bytes.fromhex(registration["attestationObject"]),
        )
        with self.client.session_transaction() as saved:
            del saved["authorized_account"]
        self.assertEqual(self.client.post("/webauthn/register", json=credential).status_code, 403)
        with self.client.session_transaction() as saved:
            saved["authorized_account"] = self.account
        identity = {
            "email": self.account,
            "user_handle": options.get_json()["user"]["id"],
            "credential_id": credential["id"],
            "public_key_algorithm": -7,
        }
        self.assertEqual(self.client.post("/webauthn/register", json=credential).get_json(), identity)

        authentication = vector["authentication"]
        with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(authentication["challenge"])):
            options = self.client.post("/webauthn/authenticate/options", json={"email": self.account})
        self.assertNotIn("allowCredentials", options.get_json())
        credential = authentication_json(
            raw_id,
            client_data=bytes.fromhex(authentication["clientDataJSON"]),
            auth_data=bytes.fromhex(authentication["authenticatorData"]),
            signature=bytes.fromhex(authentication["signature"]),
        )
        other = self.app.test_client()
        rejected = other.post("/webauthn/authenticate", json=credential)
        self.assertEqual(rejected.status_code, 400)
        self.assertEqual(rejected.get_json(), {"error": "WebAuthn verification failed"})
        with other.session_transaction() as saved:
            self.assertNotIn("logged_in", saved)
        result = self.client.post("/webauthn/authenticate", json=credential)
        self.assertEqual(result.get_json(), identity)
        with self.client.session_transaction() as saved:
            self.assertEqual(saved["logged_in"], self.account)
        self.assertEqual(self.client.post("/webauthn/authenticate", json=credential).status_code, 400)


@unittest.skipUnless((Path(__file__).parents[1] / "examples/flask/app.py").is_file(), "Requires the Flask example")
class TestFlaskSignupExample(unittest.TestCase):
    email = "new@example.org"
    origin = "https://localhost:5000"
    rp_hash = hashlib.sha256(b"localhost").digest()

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        settings = {"PYWARP_SECRET_KEY": "test-key", "PYWARP_DATABASE_URL": f"sqlite:///{directory.name}/demo.sqlite"}
        with patch.dict(os.environ, settings, clear=True):
            self.app = ScriptInfo(app_import_path="examples.flask.app:create_app").load_app()
        self.assertEqual(self.app.test_cli_runner().invoke(args=["init-db"]).exit_code, 0)
        with self.app.app_context():
            self.addCleanup(self.app.extensions["sqlalchemy"].engine.dispose)

    def signup_request(
        self, browser: FlaskClient, *, raw_id: bytes
    ) -> tuple[dict[str, object], ec.EllipticCurvePrivateKey, str]:
        options = browser.post("/webauthn/register/options", json={"email": self.email}).get_json()
        self.assertEqual(options["user"]["name"], self.email)
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "preferred")
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
        self.assertNotIn("authenticatorAttachment", options["authenticatorSelection"])
        key, private_key = make_ec_credential(raw_id)
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": self.origin, "challenge": options["challenge"]}
        ).encode()
        auth_data = (
            struct.pack(">32sBI16sH", self.rp_hash, 0x45, 0, bytes(16), len(raw_id)) + raw_id + bytes(key.public_key)
        )
        registration = registration_json(
            raw_id,
            client_data=client_data,
            attestation=cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}}),
        )
        return {**registration, "email": self.email}, private_key, options["user"]["id"]

    def test_public_signup_then_login_from_a_fresh_browser(self) -> None:
        browser = self.app.test_client()
        missing = browser.post("/webauthn/authenticate/options", json={"email": self.email})
        self.assertEqual(missing.status_code, 404)
        self.assertIn("no registered credential", missing.get_json()["error"])
        raw_id = b"demo-security-key"
        registration, private_key, user_handle = self.signup_request(browser, raw_id=raw_id)
        switched = browser.post("/webauthn/register", json={**registration, "email": "other@example.org"})
        self.assertEqual(switched.status_code, 400)
        finish = browser.post("/webauthn/register", json=registration)
        identity = {
            "email": self.email,
            "user_handle": user_handle,
            "credential_id": b64url_encode(raw_id),
            "public_key_algorithm": -7,
        }
        self.assertEqual(finish.get_json(), identity)

        fresh = self.app.test_client()
        duplicate = fresh.post("/webauthn/register/options", json={"email": self.email})
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(duplicate.get_json(), {"error": "This email is already registered. Choose Sign in."})
        auth_options = fresh.post("/webauthn/authenticate/options", json={"email": self.email}).get_json()
        self.assertEqual(auth_options["allowCredentials"], [{"type": "public-key", "id": b64url_encode(raw_id)}])
        self.assertEqual(auth_options["userVerification"], "required")
        client_data = json.dumps(
            {"type": "webauthn.get", "origin": self.origin, "challenge": auth_options["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI", self.rp_hash, 0x05, 1)
        signature = private_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        assertion = authentication_json(raw_id, client_data=client_data, auth_data=auth_data, signature=signature)
        self.assertEqual(fresh.post("/webauthn/authenticate", json=assertion).get_json(), identity)
        with fresh.session_transaction() as saved:
            self.assertEqual(saved["email"], self.email)

    def test_only_one_key_can_claim_an_email(self) -> None:
        attempts = []
        for raw_id in (b"first", b"second"):
            browser = self.app.test_client()
            registration, _, user_handle = self.signup_request(browser, raw_id=raw_id)
            attempts.append((browser, registration))
        barrier = Barrier(2)

        def finish(attempt: tuple[FlaskClient, dict[str, object]]) -> tuple[int, dict[str, object]]:
            browser, registration = attempt
            barrier.wait()
            response = browser.post("/webauthn/register", json=registration)
            return response.status_code, response.get_json()

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(finish, attempts))
        options = self.app.test_client().post("/webauthn/authenticate/options", json={"email": self.email}).get_json()
        self.assertEqual(len(options["allowCredentials"]), 1)
        self.assertCountEqual(
            outcomes,
            [
                (
                    200,
                    {
                        "email": self.email,
                        "user_handle": user_handle,
                        "credential_id": options["allowCredentials"][0]["id"],
                        "public_key_algorithm": -7,
                    },
                ),
                (409, {"error": "This email is already registered. Choose Sign in."}),
            ],
        )
