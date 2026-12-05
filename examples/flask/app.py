import os
from secrets import token_urlsafe
from urllib.parse import urlsplit

from flask import Flask, Response, jsonify, render_template, request, session
from flask_sqlalchemy import SQLAlchemy

from pywarp import CredentialError, RelyingPartyManager, VerificationError
from pywarp.flask import FlaskSQLAlchemyBackend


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
        backend = FlaskSQLAlchemyBackend(db)
        rp = RelyingPartyManager(
            "Flask passkey demo",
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

    def already_registered() -> tuple[Response, int]:
        return jsonify(error="This email is already registered. Choose Sign in."), 409

    @app.errorhandler(VerificationError)
    def rejected(error: VerificationError) -> tuple[Response, int]:
        return jsonify(error=str(error)), 400

    @app.post("/webauthn/register/options")
    def start_registration() -> Response | tuple[Response, int]:
        email = submitted_email(body())
        if backend.get_credential_ids_for_user(email):
            return already_registered()
        options = rp.start_registration(email, session_id=browser_session())
        if options["excludeCredentials"]:
            return already_registered()
        return jsonify(options)

    @app.post("/webauthn/register")
    def finish_registration() -> Response | tuple[Response, int]:
        credential = body()
        email = submitted_email(credential)
        try:
            return jsonify(rp.finish_registration(credential, expected_email=email, session_id=browser_session()))
        except CredentialError:
            if backend.get_credential_ids_for_user(email):
                return already_registered()
            raise

    @app.post("/webauthn/authenticate/options")
    def start_authentication() -> Response | tuple[Response, int]:
        email = submitted_email(body())
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            return jsonify(error="This email has no registered security key. Choose Register."), 404
        return jsonify(rp.start_authentication(email, session_id=browser_session(), credential_ids=ids))

    @app.post("/webauthn/authenticate")
    def finish_authentication() -> Response:
        assertion = rp.finish_authentication(body(), session_id=browser_session())
        session.clear()
        session["email"] = assertion["email"]
        return jsonify(assertion)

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
