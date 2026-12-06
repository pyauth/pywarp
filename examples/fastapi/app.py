"""FastAPI application demonstrating WebAuthn signup and sign-in with an email address."""

import os
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import create_engine
from starlette.middleware.sessions import SessionMiddleware

from pywarp import CredentialIdentity, RelyingPartyManager
from pywarp.exceptions import CredentialError, VerificationError
from pywarp.sqlalchemy import SQLAlchemyBackend

Email = Annotated[str, Body(embed=True, min_length=1, max_length=320)]


def create_app() -> FastAPI:
    origin = os.environ.get("PYWARP_ORIGIN", "https://localhost:8443")
    session_secret = os.environ["PYWARP_SESSION_SECRET"]
    if not session_secret:
        raise ValueError("Configure the session signing secret")
    rp_id = urlsplit(origin).hostname
    if rp_id is None:
        raise ValueError("PYWARP_ORIGIN requires a hostname")
    engine = create_engine(os.environ.get("DATABASE_URL", "sqlite:///pywarp-fastapi.db"))
    backend = SQLAlchemyBackend(engine)
    rp = RelyingPartyManager(
        "PyWARP FastAPI demo",
        rp_id=rp_id,
        expected_origins=[origin],
        credential_storage_backend=backend,
        require_user_verification=True,
    )
    backend.metadata.create_all(engine)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS demo_one_key_per_email ON pywarp_credential (email)"
        )
    app = FastAPI()
    app.add_middleware(
        SessionMiddleware,
        secret_key=session_secret,
        session_cookie="__Host-pywarp-session",
        https_only=True,
        same_site="strict",
    )

    def session_id(request: Request) -> str:
        binding: str = request.session.setdefault("session_id", secrets.token_urlsafe(32))
        return binding

    def already_registered() -> HTTPException:
        return HTTPException(status_code=409, detail="This email is already registered. Select Sign in.")

    @app.exception_handler(VerificationError)
    async def ceremony_failed(request: Request, exc: VerificationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": "WebAuthn ceremony failed"})

    @app.post("/webauthn/register/options")
    def start_registration(email: Email, *, request: Request) -> Mapping[str, object]:
        # Reject existing accounts before issuing a challenge. The unique index handles concurrent signups.
        if backend.get_credential_ids_for_user(email):
            raise already_registered()
        return rp.start_registration(email, session_id=session_id(request))

    @app.post("/webauthn/register")
    def finish_registration(credential: dict[str, object], *, email: Email, request: Request) -> CredentialIdentity:
        try:
            return rp.finish_registration(credential, expected_email=email, session_id=session_id(request))
        except CredentialError:
            if backend.get_credential_ids_for_user(email):
                raise already_registered()
            raise

    @app.post("/webauthn/authenticate/options")
    def start_authentication(email: Email, *, request: Request) -> Mapping[str, object]:
        # Non-discoverable credentials need their IDs in the browser's options.
        # The manager checks current enrollment separately when it issues the challenge.
        credential_ids = backend.get_credential_ids_for_user(email)
        if not credential_ids:
            raise HTTPException(status_code=400, detail="No credential is registered for this email.")
        return rp.start_authentication(email, session_id=session_id(request), credential_ids=credential_ids)

    @app.post("/webauthn/authenticate")
    def finish_authentication(credential: dict[str, object], *, request: Request) -> CredentialIdentity:
        identity = rp.finish_authentication(credential, session_id=session_id(request))
        request.session.clear()
        request.session["email"] = identity["email"]
        return identity

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(Path(__file__).with_name("index.html"))

    return app
