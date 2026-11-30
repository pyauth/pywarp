"""Flask routes for registering credentials and signing in with PyWARP."""

from collections.abc import Callable
from secrets import token_urlsafe

from flask import Blueprint, Response, abort, jsonify, request, session
from flask_sqlalchemy import SQLAlchemy

from .exceptions import VerificationError
from .rp import RelyingPartyManager, VerifiedAssertion
from .sqlalchemy import SQLAlchemyBackend


class FlaskSQLAlchemyBackend(SQLAlchemyBackend):
    """Use the default engine of a configured Flask-SQLAlchemy extension.

    Construct the backend inside the Flask application context. The backend owns
    the transactions for each credential or challenge operation.
    """

    def __init__(self, db: SQLAlchemy) -> None:
        super().__init__(db.engine)


def _session_id() -> str:
    binding = session.get("_pywarp_session")
    if not isinstance(binding, str) or not binding:
        binding = token_urlsafe(32)
        session["_pywarp_session"] = binding
    return binding


def _json_object() -> dict[str, object]:
    if not request.is_json:
        abort(415)
    body = request.get_json()
    if not isinstance(body, dict):
        abort(400, description="Expected a JSON object")
    return body


def create_blueprint(
    rp: RelyingPartyManager,
    *,
    enrollment_email: Callable[[], str | None],
    on_verified: Callable[[VerifiedAssertion], None],
    session_id: Callable[[], str] = _session_id,
) -> Blueprint:
    """Build a blueprint for browser WebAuthn ceremonies under ``/webauthn``.

    Supply an RP configured with the application's trusted hostname, origins and backend.
    Both registration routes call ``enrollment_email`` to authorize enrollment for
    the current request. Return the authorized account email, or ``None`` to deny it.
    After successful authentication, ``on_verified`` receives the verified account
    and credential ID so the application can establish its login session.

    By default, a random value in the Flask session binds ceremonies to a browser.
    Configure Flask's secret key, or provide a callback returning a trusted, stable
    session identifier. Register the blueprint with ``url_prefix`` to change its mount.
    """
    blueprint = Blueprint("pywarp", __name__, url_prefix="/webauthn")

    def authorized_email() -> str:
        email = enrollment_email()
        if not email:
            abort(403, description="Credential enrollment requires authorization")
        return email

    @blueprint.errorhandler(VerificationError)
    def rejected(error: VerificationError) -> tuple[Response, int]:
        return jsonify(error="WebAuthn verification failed"), 400

    @blueprint.post("/register/options")
    def registration_options() -> Response:
        email = authorized_email()
        _json_object()
        return jsonify(rp.get_registration_options(email, session_id=session_id()))

    @blueprint.post("/register")
    def register() -> Response:
        email = authorized_email()
        return jsonify(rp.register(_json_object(), email=email, session_id=session_id()))

    @blueprint.post("/authenticate/options")
    def authentication_options() -> Response:
        email = _json_object().get("email")
        if not isinstance(email, str) or not 1 <= len(email) <= 320:
            abort(400, description="Expected an email string of 1 to 320 characters")
        return jsonify(rp.get_authentication_options(email, session_id=session_id()))

    @blueprint.post("/authenticate")
    def authenticate() -> Response:
        assertion = rp.verify(_json_object(), session_id=session_id())
        on_verified(assertion)
        return jsonify(assertion)

    return blueprint
