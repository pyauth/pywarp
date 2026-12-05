import hashlib
import json
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Flask, session
from flask.cli import ScriptInfo
from flask_sqlalchemy import SQLAlchemy

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.flask import FlaskSQLAlchemyBackend, create_blueprint
from test import authentication_json, make_ec_credential, registration_json


class TestFlaskBlueprint(unittest.TestCase):
    account = "owner@example.org"

    def setUp(self) -> None:
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY="test-key", SQLALCHEMY_DATABASE_URI="sqlite://")
        db = SQLAlchemy(self.app)
        with self.app.app_context():
            backend = FlaskSQLAlchemyBackend(db)
            backend.metadata.create_all(db.engine)
            self.addCleanup(db.engine.dispose)

        def enrollment_email() -> str | None:
            email = session.get("authorized_account")
            return email if isinstance(email, str) else None

        def login(assertion: VerifiedAssertion) -> None:
            session["logged_in"] = assertion["email"]

        rp = RelyingPartyManager("Flask test", rp_id="example.org", credential_storage_backend=backend)
        self.app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_verified=login))
        self.client = self.app.test_client()

    def test_routes_reject_untrusted_enrollment_and_invalid_input(self) -> None:
        for route in ("register/options", "register"):
            self.assertEqual(self.client.post("/webauthn/" + route, json={"email": self.account}).status_code, 403)
        path = "/webauthn/authenticate/options"
        invalid_payloads: tuple[object, ...] = ({}, {"email": 1}, {"email": "a" * 321}, [])
        for invalid in invalid_payloads:
            with self.subTest(invalid=invalid):
                self.assertEqual(self.client.post(path, json=invalid).status_code, 400)
        self.assertEqual(self.client.post(path, data={"email": self.account}).status_code, 415)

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
        self.assertEqual(self.client.post("/webauthn/register", json=credential).get_json(), {"registered": True})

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
        self.assertEqual(other.post("/webauthn/authenticate", json=credential).status_code, 400)
        with other.session_transaction() as saved:
            self.assertNotIn("logged_in", saved)
        result = self.client.post("/webauthn/authenticate", json=credential)
        self.assertEqual(
            result.get_json(), {"verified": True, "email": self.account, "credential_id": credential["id"]}
        )
        with self.client.session_transaction() as saved:
            self.assertEqual(saved["logged_in"], self.account)
        self.assertEqual(self.client.post("/webauthn/authenticate", json=credential).status_code, 400)


@unittest.skipUnless((Path(__file__).parents[1] / "examples/flask/app.py").is_file(), "Requires the Flask example")
class TestFlaskSignupExample(unittest.TestCase):
    def test_public_signup_then_login_from_a_fresh_browser(self) -> None:
        settings = {"PYWARP_SECRET_KEY": "test-session-key", "PYWARP_DATABASE_URL": "sqlite://"}
        with patch.dict(os.environ, settings, clear=True):
            app = ScriptInfo(app_import_path="examples.flask.app:create_app").load_app()
        self.assertEqual(app.test_cli_runner().invoke(args=["init-db"]).exit_code, 0)
        browser = app.test_client()
        email = "new@example.org"
        options = browser.post("/webauthn/register/options", json={"email": email}).get_json()
        self.assertEqual(options["user"]["name"], email)
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "required")
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
        self.assertNotIn("authenticatorAttachment", options["authenticatorSelection"])

        raw_id = b"demo-passkey"
        key, private_key = make_ec_credential(raw_id)
        rp_hash = hashlib.sha256(b"localhost").digest()
        origin = "https://localhost:5000"
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": origin, "challenge": options["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI16sH", rp_hash, 0x45, 0, bytes(16), len(raw_id)) + raw_id + bytes(key.public_key)
        registration = registration_json(
            raw_id,
            client_data=client_data,
            attestation=cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}}),
        )
        switched = browser.post("/webauthn/register", json={**registration, "email": "other@example.org"})
        self.assertEqual(switched.status_code, 400)
        finish = browser.post("/webauthn/register", json={**registration, "email": email})
        self.assertEqual(finish.get_json(), {"registered": True})

        fresh = app.test_client()
        duplicate = fresh.post("/webauthn/register/options", json={"email": email})
        self.assertEqual(duplicate.status_code, 400)
        self.assertNotIn("excludeCredentials", duplicate.get_json())
        auth_options = fresh.post("/webauthn/authenticate/options", json={"email": email}).get_json()
        self.assertNotIn("allowCredentials", auth_options)
        client_data = json.dumps(
            {"type": "webauthn.get", "origin": origin, "challenge": auth_options["challenge"]}
        ).encode()
        auth_data = struct.pack(">32sBI", rp_hash, 0x05, 1)
        signature = private_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        assertion = authentication_json(raw_id, client_data=client_data, auth_data=auth_data, signature=signature)
        self.assertEqual(fresh.post("/webauthn/authenticate", json=assertion).get_json()["email"], email)
        with fresh.session_transaction() as saved:
            self.assertEqual(saved["email"], email)
