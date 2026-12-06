import os
from secrets import token_urlsafe
from urllib.parse import urlsplit

from flask import Flask, render_template, request, session
from flask_sqlalchemy import SQLAlchemy

from pywarp import (
    AuthenticationOptions,
    CredentialError,
    CredentialIdentity,
    RegistrationOptions,
    RelyingPartyManager,
    VerificationError,
)
from pywarp.sqlalchemy import SQLAlchemyBackend


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ["PYWARP_SECRET_KEY"],
        SQLALCHEMY_DATABASE_URI=os.environ.get("PYWARP_DATABASE_URL", "sqlite:///pywarp.sqlite3"),
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    origin = os.environ.get("PYWARP_ORIGIN", "https://localhost:5000")
    if not app.secret_key:
        raise ValueError("Configure PYWARP_SECRET_KEY to sign browser sessions")
    db = SQLAlchemy(app)
    with app.app_context():
        backend = SQLAlchemyBackend(db.engine)
        rp = RelyingPartyManager(
            "PyWARP Flask demo",
            rp_id=os.environ.get("PYWARP_RP_ID", urlsplit(origin).hostname or ""),
            expected_origins=[origin],
            credential_storage_backend=backend,
            require_user_verification=True,
        )

    def body() -> dict[str, object]:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise VerificationError("Expected a JSON object")
        return data

    def submitted_email(data: dict[str, object]) -> str:
        email = data.get("email")
        if not isinstance(email, str) or not 1 <= len(email) <= 320:
            raise VerificationError("Enter an email address")
        return email

    def browser_session() -> str:
        return str(session.setdefault("browser", token_urlsafe(32)))

    def already_registered() -> tuple[dict[str, str], int]:
        return {"error": "This email is already registered. Choose Sign in."}, 409

    @app.errorhandler(VerificationError)
    def rejected(error: VerificationError) -> tuple[dict[str, str], int]:
        return {"error": str(error)}, 400

    @app.post("/webauthn/register/options")
    def start_registration() -> RegistrationOptions | tuple[dict[str, str], int]:
        email = submitted_email(body())
        # Reject existing accounts before issuing a challenge. The unique index handles concurrent signups.
        if backend.get_credential_ids_for_user(email):
            return already_registered()
        return rp.start_registration(email, session_id=browser_session())

    @app.post("/webauthn/register")
    def finish_registration() -> CredentialIdentity | tuple[dict[str, str], int]:
        credential = body()
        email = submitted_email(credential)
        try:
            return rp.finish_registration(credential, expected_email=email, session_id=browser_session())
        except CredentialError:
            if backend.get_credential_ids_for_user(email):
                return already_registered()
            raise

    @app.post("/webauthn/authenticate/options")
    def start_authentication() -> AuthenticationOptions | tuple[dict[str, str], int]:
        email = submitted_email(body())
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            return {"error": "This email has no registered credential. Choose Register."}, 404
        return rp.start_authentication(email, session_id=browser_session(), credential_ids=ids)

    @app.post("/webauthn/authenticate")
    def finish_authentication() -> CredentialIdentity:
        identity = rp.finish_authentication(body(), session_id=browser_session())
        session.clear()
        session["email"] = identity["email"]
        return identity

    @app.cli.command("init-db")
    def init_db() -> None:
        with db.engine.begin() as connection:
            backend.metadata.create_all(connection)
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS demo_signup_email ON pywarp_credential (email)"
            )

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    return app
