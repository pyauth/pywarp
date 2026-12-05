import os
from urllib.parse import urlsplit

from flask import Flask, abort, render_template, request, session
from flask_sqlalchemy import SQLAlchemy

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.flask import FlaskSQLAlchemyBackend, create_blueprint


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
            require_resident_key=True,
            new_accounts_only=True,
        )

    def signup_email() -> str:
        body = request.get_json()
        email = body.get("email") if isinstance(body, dict) else None
        if not isinstance(email, str) or not 1 <= len(email) <= 320:
            abort(400, description="Enter an email address")
        return email

    def login(assertion: VerifiedAssertion) -> None:
        session.clear()
        session["email"] = assertion["email"]

    app.register_blueprint(create_blueprint(rp, enrollment_email=signup_email, on_verified=login))

    @app.cli.command("init-db")
    def init_db() -> None:
        backend.metadata.create_all(db.engine)

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    return app
