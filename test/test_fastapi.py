import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from starlette.middleware.sessions import SessionMiddleware

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.fastapi import WebAuthnRouter
from pywarp.sqlalchemy import SQLAlchemyBackend
from pywarp.util import b64url_encode
from test import authentication_json, registration_json


class TestFastAPI(unittest.IsolatedAsyncioTestCase):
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

        async def session_id(request: Request) -> str:
            value = request.session.setdefault("id", uuid4().hex)
            assert isinstance(value, str)
            return value

        def enrollment_email(request: Request) -> str:
            if request.headers.get("Authorization") != "Bearer test":
                raise HTTPException(status_code=403)
            return account

        def sign_in(identity: VerifiedAssertion, *, request: Request, response: Response) -> None:
            response.headers["X-Account"] = identity["email"]

        router = WebAuthnRouter(rp, session_id=session_id, enrollment_email=enrollment_email, on_sign_in=sign_in)
        app.include_router(router, prefix="/webauthn")
        self.assertEqual(len(app.openapi()["paths"]), 4)
        asgi = httpx.ASGITransport(app=app)
        async with (
            httpx.AsyncClient(transport=asgi, base_url="https://example.org") as browser,
            httpx.AsyncClient(transport=asgi, base_url="https://example.org") as other_browser,
        ):
            authorize = {"Authorization": "Bearer test"}
            denied = await browser.post("/webauthn/register/options")
            self.assertEqual(denied.status_code, 403)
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
            self.assertEqual(registered.json(), {"registered": True})
            with patch("pywarp.rp.secrets.token_bytes", return_value=bytes.fromhex(authentication["challenge"])):
                options = await browser.post("/webauthn/authenticate/options", json={"email": account})
            self.assertEqual(options.status_code, 200)
            self.assertNotIn("allowCredentials", options.json())
            rejected = await other_browser.post("/webauthn/authenticate", json=assertion)
            self.assertEqual(rejected.status_code, 400)
            self.assertNotIn("X-Account", rejected.headers)
            result = await browser.post("/webauthn/authenticate", json={**assertion, "email": "untrusted"})
            self.assertEqual(
                result.json(), {"verified": True, "email": account, "credential_id": b64url_encode(raw_id)}
            )
            self.assertEqual(result.headers["X-Account"], account)
            replay = await browser.post("/webauthn/authenticate", json=assertion)
            self.assertEqual(replay.status_code, 400)
            malformed = await browser.post("/webauthn/authenticate", json={})
            self.assertEqual(malformed.status_code, 422)
