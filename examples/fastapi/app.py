"""Single-account FastAPI application demonstrating passkey enrollment and sign-in."""

import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import create_engine
from starlette.middleware.sessions import SessionMiddleware

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.fastapi import WebAuthnRouter
from pywarp.sqlalchemy import SQLAlchemyBackend


def create_app() -> FastAPI:
    origin = os.environ.get("PYWARP_ORIGIN", "https://localhost:8443")
    email = os.environ.get("PYWARP_EMAIL", "user@example.org")
    enrollment_token = os.environ["PYWARP_ENROLLMENT_TOKEN"].encode()
    session_secret = os.environ["PYWARP_SESSION_SECRET"]
    if not enrollment_token or not session_secret or not email:
        raise ValueError("Configure the account email, enrollment token and session signing secret")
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
        require_user_verification=True,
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

    def enrollment_email(credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer())) -> str:
        if not secrets.compare_digest(credentials.credentials.encode(), enrollment_token):
            raise HTTPException(status_code=403, detail="Invalid enrollment token")
        return email

    def sign_in(assertion: VerifiedAssertion, *, request: Request, response: Response) -> None:
        request.session.clear()
        request.session["email"] = assertion["email"]

    app.include_router(
        WebAuthnRouter(rp, session_id=session_id, enrollment_email=enrollment_email, on_sign_in=sign_in),
        prefix="/webauthn",
    )

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(Path(__file__).with_name("index.html"))

    return app
