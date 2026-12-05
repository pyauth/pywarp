import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import cbor2
import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from starlette.middleware.sessions import SessionMiddleware

from pywarp import CredentialIdentity, RelyingPartyManager
from pywarp.fastapi import WebAuthnRouter
from pywarp.sqlalchemy import SQLAlchemyBackend
from pywarp.util import b64url_encode
from test import authentication_json, make_ec_credential, registration_json


class TestFastAPI(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(
        (Path(__file__).resolve().parents[1] / "examples/fastapi/app.py").is_file(), "Checkout example"
    )
    async def test_example_signup_and_sign_in(self) -> None:
        from examples.fastapi.app import create_app

        email = "new-user@example.org"
        origin = "https://example.org"
        with patch.dict(
            os.environ,
            {
                "PYWARP_ORIGIN": origin,
                "DATABASE_URL": f"sqlite:///file:fastapi-{uuid4().hex}?mode=memory&cache=shared&uri=true",
                "PYWARP_SESSION_SECRET": "demo signing secret",
            },
            clear=True,
        ):
            app = create_app()
        asgi = httpx.ASGITransport(app=app)
        raw_id = b"example-passkey"
        credential, private_key = make_ec_credential(raw_id)
        rp_hash = hashlib.sha256(b"example.org").digest()

        def signup_body(challenge: str, *, key_id: bytes, public_key: bytes) -> dict[str, object]:
            client_data = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode()
            attested = struct.pack(">32sBI16sH", rp_hash, 0x45, 0, bytes(16), len(key_id)) + key_id + public_key
            registration = registration_json(
                key_id,
                client_data=client_data,
                attestation=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": attested}),
            )
            return {"email": email, "credential": registration}

        async with (
            httpx.AsyncClient(transport=asgi, base_url=origin) as browser,
            httpx.AsyncClient(transport=asgi, base_url=origin) as other_browser,
        ):
            unknown = await browser.post("/webauthn/authenticate/options", json={"email": email})
            self.assertEqual(unknown.status_code, 400)
            self.assertEqual(unknown.json(), {"detail": "No credential is registered for this email."})
            start = await browser.post("/webauthn/register/options", json={"email": email})
            self.assertEqual(start.status_code, 200)
            options = start.json()
            self.assertEqual(options["user"]["name"], email)
            self.assertEqual(options["authenticatorSelection"]["residentKey"], "preferred")
            self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
            self.assertNotIn("authenticatorAttachment", options["authenticatorSelection"])
            other_start = await other_browser.post("/webauthn/register/options", json={"email": email})
            self.assertEqual(other_start.status_code, 200)
            signup = signup_body(options["challenge"], key_id=raw_id, public_key=bytes(credential.public_key))
            denied = await other_browser.post("/webauthn/register", json=signup)
            self.assertEqual(denied.status_code, 400)
            switched = await browser.post("/webauthn/register", json={**signup, "email": "other@example.org"})
            self.assertEqual(switched.status_code, 400)
            registered = await browser.post("/webauthn/register", json=signup)
            identity = {
                "email": email,
                "user_handle": options["user"]["id"],
                "credential_id": b64url_encode(raw_id),
                "public_key_algorithm": -7,
            }
            self.assertEqual(registered.json(), identity)
            duplicate = await other_browser.post("/webauthn/register/options", json={"email": email})
            self.assertEqual(duplicate.status_code, 409)
            self.assertIn("already registered", duplicate.json()["detail"])
            second_id = b"second-key"
            second_key, _ = make_ec_credential(second_id)
            competing = signup_body(
                other_start.json()["challenge"], key_id=second_id, public_key=bytes(second_key.public_key)
            )
            rejected = await other_browser.post("/webauthn/register", json=competing)
            self.assertEqual(rejected.status_code, 409)
            self.assertEqual(rejected.json(), duplicate.json())

            signin = await other_browser.post("/webauthn/authenticate/options", json={"email": email})
            options = signin.json()
            self.assertEqual(options["userVerification"], "required")
            self.assertEqual(options["allowCredentials"], [{"type": "public-key", "id": b64url_encode(raw_id)}])
            client_data = json.dumps(
                {"type": "webauthn.get", "challenge": options["challenge"], "origin": origin}
            ).encode()
            auth_data = struct.pack(">32sBI", rp_hash, 0x05, 1)
            signature = private_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
            assertion = authentication_json(raw_id, client_data=client_data, auth_data=auth_data, signature=signature)
            result = await other_browser.post("/webauthn/authenticate", json=assertion)
            self.assertEqual(result.json(), identity)
            self.assertIn("__Host-pywarp-session", result.cookies)

    async def test_enrollment_and_browser_session_sign_in(self) -> None:
        fixture = json.loads((Path(__file__).parent / "fixtures/webauthn-3.json").read_text())["vectors"][0]
        raw_id = bytes.fromhex(fixture["credentialId"])
        account = "user@example.org"
        registration = fixture["registration"]
        authentication = fixture["authentication"]
        enrollment = registration_json(
            raw_id,
            client_data=bytes.fromhex(registration["clientDataJSON"]),
            attestation=bytes.fromhex(registration["attestationObject"]),
        )
        assertion = authentication_json(
            raw_id,
            client_data=bytes.fromhex(authentication["clientDataJSON"]),
            auth_data=bytes.fromhex(authentication["authenticatorData"]),
            signature=bytes.fromhex(authentication["signature"]),
        )
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        engine = create_engine(URL.create("sqlite", database=str(Path(temp.name) / "app.db")))
        self.addCleanup(engine.dispose)
        backend = SQLAlchemyBackend(engine)
        backend.metadata.create_all(engine)
        app = FastAPI()
        app.add_middleware(SessionMiddleware, secret_key="test signing key", https_only=True)
        rp = RelyingPartyManager("W3C", rp_id="example.org", credential_storage_backend=backend)

        async def session_id(request: Request, *, response: Response) -> str:
            response.headers["X-Session"] = "active"
            value = request.session.setdefault("id", uuid4().hex)
            assert isinstance(value, str)
            return value

        def enrollment_email(request: Request) -> str:
            if request.headers.get("Authorization") != "Bearer test":
                raise HTTPException(status_code=403)
            return account

        def sign_in(identity: CredentialIdentity, *, request: Request, response: Response) -> None:
            response.headers["X-Account"] = identity["email"]

        router = WebAuthnRouter(rp, session_id=session_id, enrollment_email=enrollment_email, on_sign_in=sign_in)
        app.include_router(router, prefix="/webauthn")
        api = app.openapi()
        self.assertEqual(len(api["paths"]), 4)
        identity_schema = api["components"]["schemas"]["CredentialIdentityResponse"]
        self.assertEqual(
            set(identity_schema["required"]), {"email", "user_handle", "credential_id", "public_key_algorithm"}
        )
        self.assertEqual(identity_schema["properties"]["public_key_algorithm"]["type"], "integer")
        for path, name in (
            ("/webauthn/register/options", "RegistrationOptions"),
            ("/webauthn/authenticate/options", "AuthenticationOptions"),
            ("/webauthn/register", "CredentialIdentityResponse"),
            ("/webauthn/authenticate", "CredentialIdentityResponse"),
        ):
            responses = api["paths"][path]["post"]["responses"]
            schema = responses["200"]["content"]["application/json"]["schema"]
            self.assertEqual(schema["$ref"], f"#/components/schemas/{name}")
            error = responses["400"]["content"]["application/json"]["schema"]
            error_schema = api["components"]["schemas"][error["$ref"].split("/")[-1]]
            self.assertEqual(error_schema["properties"]["detail"]["type"], "string")
        registration_schema = api["components"]["schemas"]["RegistrationOptions"]
        self.assertIn("user", registration_schema["required"])
        self.assertIn("rp", registration_schema["required"])
        self.assertIn("pubKeyCredParams", registration_schema["required"])
        authentication_schema = api["components"]["schemas"]["AuthenticationOptions"]
        self.assertIn("challenge", authentication_schema["required"])
        self.assertIn("allowCredentials", authentication_schema["properties"])
        self.assertNotIn("allowCredentials", authentication_schema["required"])
        asgi = httpx.ASGITransport(app=app)
        async with (
            httpx.AsyncClient(transport=asgi, base_url="https://example.org") as browser,
            httpx.AsyncClient(transport=asgi, base_url="https://example.org") as other_browser,
        ):
            authorize = {"Authorization": "Bearer test"}
            denied = await browser.post("/webauthn/register/options")
            self.assertEqual(denied.status_code, 403)
            for path, method, defaults in (
                ("/webauthn/register/options", "start_registration", rp.start_registration(account, session_id="test")),
                (
                    "/webauthn/authenticate/options",
                    "start_authentication",
                    rp.start_authentication(account, session_id="test"),
                ),
            ):
                extended_options = {
                    **defaults,
                    "extensions": {"futureExtension": {"nested": [42]}},
                    "futureOption": "value",
                }
                with patch.object(rp, method, return_value=extended_options):
                    received = await browser.post(path, headers=authorize, json={"email": account})
                self.assertEqual(received.json(), extended_options)
                self.assertEqual(received.headers["X-Session"], "active")
            for invalid_email in ("", "x" * 321):
                response = await browser.post("/webauthn/authenticate/options", json={"email": invalid_email})
                self.assertEqual(response.status_code, 422)
            with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(registration["challenge"])):
                options = await browser.post(
                    "/webauthn/register/options", headers=authorize, json={"email": "untrusted"}
                )
            self.assertEqual(options.json()["user"]["name"], account)
            denied = await browser.post("/webauthn/register", json=enrollment)
            self.assertEqual(denied.status_code, 403)
            denied = await other_browser.post("/webauthn/register", headers=authorize, json=enrollment)
            self.assertEqual(denied.status_code, 400)
            registered = await browser.post("/webauthn/register", headers=authorize, json=enrollment)
            identity = {
                "email": account,
                "user_handle": options.json()["user"]["id"],
                "credential_id": b64url_encode(raw_id),
                "public_key_algorithm": -7,
            }
            self.assertEqual(registered.json(), identity)
            with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(authentication["challenge"])):
                options = await browser.post("/webauthn/authenticate/options", json={"email": account})
            self.assertEqual(options.status_code, 200)
            self.assertNotIn("allowCredentials", options.json())
            rejected = await other_browser.post("/webauthn/authenticate", json=assertion)
            self.assertEqual(rejected.status_code, 400)
            self.assertEqual(rejected.json(), {"detail": "WebAuthn ceremony failed"})
            self.assertNotIn("X-Account", rejected.headers)
            result = await browser.post("/webauthn/authenticate", json={**assertion, "email": "untrusted"})
            self.assertEqual(result.json(), identity)
            self.assertEqual(result.headers["X-Account"], account)
            replay = await browser.post("/webauthn/authenticate", json=assertion)
            self.assertEqual(replay.status_code, 400)
            malformed = await browser.post("/webauthn/authenticate", json={})
            self.assertEqual(malformed.status_code, 422)
