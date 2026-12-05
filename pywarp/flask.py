"""Flask routes for registering credentials and signing in with PyWARP."""

from collections.abc import Callable
from secrets import token_urlsafe

from flask import Blueprint, abort, current_app, jsonify, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Response

from .exceptions import VerificationError
from .rp import CredentialIdentity, RelyingPartyManager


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
    on_sign_in: Callable[[CredentialIdentity], None],
    session_id: Callable[[], str] = _session_id,
) -> Blueprint:
    """Build a blueprint for browser WebAuthn ceremonies under ``/webauthn``.

    Supply an RP configured with the application's RP ID, allowed origins and storage backend.
    Both registration routes call ``enrollment_email`` to authorize enrollment for
    the current request. Return the authorized account email, or ``None`` to deny it.
    After successful authentication, ``on_sign_in(identity)`` receives the verified ``CredentialIdentity``
    so the application can establish its login session.

    By default, a random value in the Flask session binds ceremonies to a browser.
    Configure Flask's secret key, or provide a callback returning a trusted, stable
    session identifier. Register the blueprint with ``url_prefix`` to change its mount.
    Verification and HTTP errors raised while handling a route return an ``error``
    message in JSON. Flask handles routing errors such as an unmatched URL or method.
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

    @blueprint.errorhandler(HTTPException)
    def http_error(error: HTTPException) -> Response:
        response = error.get_response(request.environ)
        response.set_data(current_app.json.dumps({"error": error.description}))
        response.mimetype = "application/json"
        return response

    @blueprint.post("/register/options")
    def start_registration() -> Response:
        email = authorized_email()
        _json_object()
        return jsonify(rp.start_registration(email, session_id=session_id()))

    @blueprint.post("/register")
    def finish_registration() -> Response:
        email = authorized_email()
        return jsonify(rp.finish_registration(_json_object(), expected_email=email, session_id=session_id()))

    @blueprint.post("/authenticate/options")
    def start_authentication() -> Response:
        email = _json_object().get("email")
        if not isinstance(email, str) or not 1 <= len(email) <= 320:
            abort(400, description="Expected an email string of 1 to 320 characters")
        return jsonify(rp.start_authentication(email, session_id=session_id()))

    @blueprint.post("/authenticate")
    def finish_authentication() -> Response:
        identity = rp.finish_authentication(_json_object(), session_id=session_id())
        on_sign_in(identity)
        return jsonify(identity)

    return blueprint
