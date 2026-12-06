import os
from secrets import token_urlsafe
from urllib.parse import urlsplit

from flask import Flask, abort, render_template, request, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import String
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from pywarp import AuthenticationOptions, RegistrationOptions, RelyingPartyManager, VerificationError
from pywarp.sqlalchemy import SQLAlchemyBackend
from pywarp.util import b64url_encode

db = SQLAlchemy()


class User(db.Model):
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ["PYWARP_SECRET_KEY"],
        SQLALCHEMY_DATABASE_URI=os.environ.get("PYWARP_DATABASE_URL", "sqlite:///mfa.sqlite3"),
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    db.init_app(app)
    origin = os.environ.get("PYWARP_ORIGIN", "https://localhost:5000")
    with app.app_context():
        backend = SQLAlchemyBackend(db.engine)
    rp = RelyingPartyManager(
        "PyWARP Flask MFA",
        rp_id=urlsplit(origin).hostname or "",
        expected_origins=[origin],
        credential_storage_backend=backend,
    )

    @app.cli.command("init-db")
    def init_db() -> None:
        db.create_all()
        backend.metadata.create_all(db.engine)

    @app.before_request
    def require_json_post() -> None:
        if request.method == "POST" and not isinstance(request.get_json(), dict):
            abort(400, "Expected a JSON object")

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException) -> tuple[dict[str, str], int]:
        return {"error": error.description}, error.code or 500

    @app.errorhandler(VerificationError)
    def rejected(error: VerificationError) -> tuple[dict[str, str], int]:
        return {"error": "Security key verification failed"}, 400

    def enrolled_keys() -> list[bytes]:
        if "account" not in session:
            abort(401, "Sign in with your password")
        return backend.get_credential_ids_for_user(session["account"])

    def require_signed_in() -> list[bytes]:
        keys = enrolled_keys()
        if keys and not session.get("verified"):
            abort(403, "Verify your security key")
        return keys

    @app.get("/")
    def index() -> str:
        keys = enrolled_keys() if "account" in session else []
        return render_template(
            "index.html", keys=[b64url_encode(key) for key in keys], needs_key=keys and not session.get("verified")
        )

    @app.post("/register")
    @app.post("/login")
    def password_sign_in() -> dict[str, str]:
        username = request.json.get("username")
        password = request.json.get("password")
        if not isinstance(username, str) or not 1 <= len(username) <= 64:
            abort(400, "Enter a username of up to 64 characters")
        if not isinstance(password, str) or not password:
            abort(400, "Enter a password")
        if request.path == "/register":
            user = User(username=username, password_hash=generate_password_hash(password))
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                abort(409, "Username already registered")
        else:
            user = db.session.scalar(db.select(User).filter_by(username=username))
            if user is None or not check_password_hash(user.password_hash, password):
                abort(401, "Invalid username or password")
        session.clear()
        # PyWARP identifies accounts by email. Use a stable internal address for each username.
        session.update(account=f"{user.id}@users.invalid", username=user.username, browser=token_urlsafe(32))
        return {}

    @app.post("/webauthn/register/options")
    def start_registration() -> RegistrationOptions:
        require_signed_in()
        options = rp.start_registration(
            session["account"], session_id=session["browser"], display_name=session["username"]
        )
        options["user"]["name"] = session["username"]
        return options

    @app.post("/webauthn/register")
    def finish_registration() -> dict[str, str]:
        require_signed_in()
        rp.finish_registration(request.json, expected_email=session["account"], session_id=session["browser"])
        session["verified"] = True
        return {}

    @app.post("/webauthn/authenticate/options")
    def start_authentication() -> AuthenticationOptions:
        keys = enrolled_keys()
        if not keys:
            abort(400, "No security keys enrolled")
        return rp.start_authentication(session["account"], session_id=session["browser"], credential_ids=keys)

    @app.post("/webauthn/authenticate")
    def finish_authentication() -> dict[str, str]:
        enrolled_keys()
        rp.finish_authentication(request.json, expected_email=session["account"], session_id=session["browser"])
        session["verified"] = True
        return {}

    @app.post("/webauthn/remove")
    def remove_key() -> dict[str, str]:
        for key in require_signed_in():
            if b64url_encode(key) == request.json.get("id"):
                backend.remove_credential_for_user(session["account"], credential_id=key)
                return {}
        abort(404, "Unknown security key")

    @app.post("/logout")
    def logout() -> dict[str, str]:
        session.clear()
        return {}

    return app
