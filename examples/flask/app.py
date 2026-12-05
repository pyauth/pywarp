import os
from hmac import compare_digest
from urllib.parse import urlsplit

from flask import Flask, render_template, request, session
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
    account = os.environ.get("PYWARP_ACCOUNT_EMAIL", "owner@example.org")
    enrollment_token = os.environ["PYWARP_ENROLLMENT_TOKEN"].encode()
    if not app.secret_key or not account or not enrollment_token:
        raise ValueError("Configure a secret key, account email and enrollment token")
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

    def enrollment_email() -> str | None:
        token = request.headers.get("X-Enrollment-Token", "").encode()
        return account if compare_digest(token, enrollment_token) else None

    def login(assertion: VerifiedAssertion) -> None:
        session.clear()
        session["email"] = assertion["email"]

    app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_verified=login))

    @app.cli.command("init-db")
    def init_db() -> None:
        backend.metadata.create_all(db.engine)

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    return app
