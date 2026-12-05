import json
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask, session
from flask_sqlalchemy import SQLAlchemy

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.flask import FlaskSQLAlchemyBackend, create_blueprint
from test import authentication_json, registration_json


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
