import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from flask.cli import ScriptInfo
from flask.testing import FlaskClient
from werkzeug.security import check_password_hash

from pywarp.util import b64url_encode
from test import authentication_json, make_ec_credential, registration_json


@unittest.skipUnless(
    (Path(__file__).parents[1] / "examples/flask_mfa/app.py").is_file(), "Requires the Flask MFA example"
)
class TestFlaskMFAExample(unittest.TestCase):
    account = {"username": "alice", "password": "a long demo password"}
    origin = "https://localhost:5000"
    rp_hash = hashlib.sha256(b"localhost").digest()
    enroll = "/webauthn/register"
    verify = "/webauthn/authenticate"
    remove = "/webauthn/remove"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        settings = {
            "PYWARP_SECRET_KEY": "test-key",
            "PYWARP_DATABASE_URL": f"sqlite:///{directory.name}/mfa.sqlite",
            "PYWARP_ORIGIN": self.origin,
        }
        with patch.dict(os.environ, settings):
            self.app = ScriptInfo(app_import_path="examples.flask_mfa.app:create_app").load_app()
        self.assertEqual(self.app.test_cli_runner().invoke(args=["init-db"]).exit_code, 0)
        with self.app.app_context():
            self.addCleanup(self.app.extensions["sqlalchemy"].engine.dispose)
        self.browser = self.app.test_client()

    def enroll_key(
        self, browser: FlaskClient, *, key_id: bytes, existing: tuple[bytes, ...] = ()
    ) -> ec.EllipticCurvePrivateKey:
        options = browser.post(self.enroll + "/options", json={}).get_json()
        self.assertCountEqual(
            options["excludeCredentials"], [{"type": "public-key", "id": b64url_encode(i)} for i in existing]
        )
        key, private_key = make_ec_credential(key_id)
        client_data = json.dumps(
            {"type": "webauthn.create", "origin": self.origin, "challenge": options["challenge"]}
        ).encode()
        data = struct.pack(">32sBI16sH", self.rp_hash, 0x45, 0, bytes(16), len(key_id)) + key_id + bytes(key.public_key)
        credential = registration_json(
            key_id, client_data=client_data, attestation=cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}})
        )
        self.assertEqual(browser.post(self.enroll, json=credential).status_code, 200)
        return private_key

    def test_password_then_either_enrolled_key(self) -> None:
        self.assertEqual(self.browser.post("/register", json=self.account).status_code, 200)
        self.assertIn(b"Signed in as alice", self.browser.get("/").data)
        bob = self.app.test_client()
        self.assertEqual(bob.post("/register", json={**self.account, "username": "bob"}).status_code, 200)
        self.enroll_key(bob, key_id=b"bobs-key")

        primary = self.enroll_key(self.browser, key_id=b"primary")
        backup = self.enroll_key(self.browser, key_id=b"backup", existing=(b"primary",))
        key_list = self.browser.get("/").data
        for key_id in (b"primary", b"backup"):
            self.assertIn(b64url_encode(key_id).encode(), key_list)
        self.assertEqual(self.browser.post(self.remove, json={"id": b64url_encode(b"bobs-key")}).status_code, 404)
        self.assertIn(b64url_encode(b"bobs-key").encode(), bob.get("/").data)
        for key_id, key in ((b"primary", primary), (b"backup", backup)):
            with self.subTest(key_id=key_id):
                self.assertEqual(self.browser.post("/logout", json={}).status_code, 200)
                self.assertEqual(self.browser.post("/login", json=self.account).status_code, 200)
                self.assertIn(b"Verify your security key", self.browser.get("/").data)
                self.assertEqual(self.browser.post(self.enroll + "/options", json={}).status_code, 403)
                self.assertEqual(self.browser.post(self.remove, json={"id": b64url_encode(key_id)}).status_code, 403)
                options = self.browser.post(self.verify + "/options", json={}).get_json()
                self.assertCountEqual(
                    options["allowCredentials"],
                    [{"type": "public-key", "id": b64url_encode(i)} for i in (b"primary", b"backup")],
                )
                client_data = json.dumps(
                    {"type": "webauthn.get", "origin": self.origin, "challenge": options["challenge"]}
                ).encode()
                data = struct.pack(">32sBI", self.rp_hash, 0x05, 1)
                signature = key.sign(data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
                assertion = authentication_json(key_id, client_data=client_data, auth_data=data, signature=signature)
                self.assertEqual(self.browser.post(self.verify, json=assertion).status_code, 200)
                self.assertIn(b"Signed in as alice", self.browser.get("/").data)
        self.assertEqual(self.browser.post(self.remove, json={"id": b64url_encode(b"backup")}).status_code, 200)
        key_list = self.browser.get("/").data
        self.assertNotIn(b64url_encode(b"backup").encode(), key_list)
        self.assertIn(b64url_encode(b"primary").encode(), key_list)
        self.assertEqual(self.browser.post(self.remove, json={"id": b64url_encode(b"primary")}).status_code, 200)
        fresh = self.app.test_client()
        self.assertEqual(fresh.post("/login", json=self.account).status_code, 200)
        self.assertIn(b"Signed in as alice", fresh.get("/").data)

    def test_password_only_account_and_anonymous_access(self) -> None:
        self.assertEqual(self.browser.post("/register", json=self.account).status_code, 200)
        with self.app.app_context(), self.app.extensions["sqlalchemy"].engine.connect() as connection:
            stored = connection.exec_driver_sql("SELECT password_hash FROM user").scalar_one()
        self.assertTrue(check_password_hash(stored, self.account["password"]))
        fresh = self.app.test_client()
        self.assertEqual(fresh.post("/register", json=self.account).status_code, 409)
        self.assertEqual(fresh.post("/login", json={**self.account, "password": "wrong password"}).status_code, 401)
        for path in (self.enroll + "/options", self.enroll, self.verify + "/options", self.verify, self.remove):
            with self.subTest(path=path):
                self.assertEqual(fresh.post(path, json={}).status_code, 401)
        self.assertEqual(fresh.post("/login", json=self.account).status_code, 200)
        self.assertIn(b"Signed in as alice", fresh.get("/").data)
