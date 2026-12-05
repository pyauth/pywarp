"""FastAPI application demonstrating WebAuthn signup and sign-in with an email address."""

import os
import secrets
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import create_engine
from starlette.middleware.sessions import SessionMiddleware

from pywarp import AuthenticationOptions, CredentialIdentity, RegistrationOptions, RelyingPartyManager
from pywarp.exceptions import CredentialError, VerificationError
from pywarp.fastapi import AuthenticationCredential, CredentialIdentityResponse, RegistrationCredential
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
        value = request.session.get("session_id")
        if not isinstance(value, str):
            value = request.session["session_id"] = secrets.token_urlsafe(32)
        return value

    def already_registered() -> HTTPException:
        return HTTPException(status_code=409, detail="This email is already registered. Select Sign in.")

    @app.exception_handler(VerificationError)
    async def ceremony_failed(request: Request, exc: VerificationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": "WebAuthn ceremony failed"})

    @app.post("/webauthn/register/options", response_model=None, responses={200: {"model": RegistrationOptions}})
    def start_registration(email: Email, *, request: Request) -> RegistrationOptions:
        if backend.get_credential_ids_for_user(email):
            raise already_registered()
        options = rp.start_registration(email, session_id=session_id(request))
        if options["excludeCredentials"]:
            raise already_registered()
        return options

    @app.post("/webauthn/register", response_model=CredentialIdentityResponse)
    def finish_registration(
        credential: RegistrationCredential, *, email: Email, request: Request
    ) -> CredentialIdentity:
        try:
            return rp.finish_registration(credential.model_dump(), expected_email=email, session_id=session_id(request))
        except CredentialError:
            if backend.get_credential_ids_for_user(email):
                raise already_registered()
            raise

    @app.post("/webauthn/authenticate/options", response_model=None, responses={200: {"model": AuthenticationOptions}})
    def start_authentication(email: Email, *, request: Request) -> AuthenticationOptions:
        credential_ids = backend.get_credential_ids_for_user(email)
        if not credential_ids:
            raise HTTPException(status_code=400, detail="No credential is registered for this email.")
        return rp.start_authentication(email, session_id=session_id(request), credential_ids=credential_ids)

    @app.post("/webauthn/authenticate", response_model=CredentialIdentityResponse)
    def finish_authentication(credential: AuthenticationCredential, *, request: Request) -> CredentialIdentity:
        identity = rp.finish_authentication(credential.model_dump(), session_id=session_id(request))
        request.session.clear()
        request.session["email"] = identity["email"]
        return identity

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(Path(__file__).with_name("index.html"))

    return app
