"""FastAPI application demonstrating email and passkey signup and sign-in."""

import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy import create_engine
from starlette.middleware.sessions import SessionMiddleware

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.fastapi import WebAuthnRouter
from pywarp.sqlalchemy import SQLAlchemyBackend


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
        "Passkey example",
        rp_id=rp_id,
        expected_origins=[origin],
        credential_storage_backend=backend,
        new_accounts_only=True,
        require_user_verification=True,
        require_resident_key=True,
    )
    backend.metadata.create_all(engine)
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

    def signup_email(x_signup_email: str = Header(min_length=1, max_length=320)) -> str:
        return x_signup_email

    def sign_in(assertion: VerifiedAssertion, *, request: Request, response: Response) -> None:
        request.session.clear()
        request.session["email"] = assertion["email"]

    app.include_router(
        WebAuthnRouter(rp, session_id=session_id, enrollment_email=signup_email, on_sign_in=sign_in),
        prefix="/webauthn",
    )

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(Path(__file__).with_name("index.html"))

    return app
