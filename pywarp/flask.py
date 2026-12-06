"""Flask routes for registering credentials and signing in with PyWARP."""

from collections.abc import Callable
from secrets import token_urlsafe

from flask import Blueprint, abort, request, session

from .exceptions import VerificationError
from .rp import AuthenticationOptions, CredentialIdentity, RegistrationOptions, RelyingPartyManager


def _session_id() -> str:
    # Flask's signed session carries this server-issued value across the two requests.
    binding: str = session.setdefault("_pywarp_session", token_urlsafe(32))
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
) -> Blueprint:
    """Build a blueprint for browser WebAuthn ceremonies under ``/webauthn``.

    Supply an RP configured with the application's RP ID, allowed origins and storage backend.
    Both registration routes call ``enrollment_email`` to authorize enrollment for
    the current request. Return the authorized account email, or ``None`` to deny it.
    After successful authentication, ``on_sign_in(identity)`` receives the verified ``CredentialIdentity``
    so the application can establish its login session.

    Configure Flask's secret key. A random value in the Flask session binds each
    challenge to the browser. WebAuthn verification failures return a JSON error
    with HTTP 400. Flask handles HTTP exceptions raised by the views or callbacks.
    """
    blueprint = Blueprint("pywarp", __name__, url_prefix="/webauthn")

    def authorized_email() -> str:
        email = enrollment_email()
        if not email:
            abort(403, description="Credential enrollment requires authorization")
        return email

    @blueprint.errorhandler(VerificationError)
    def rejected(error: VerificationError) -> tuple[dict[str, str], int]:
        return {"error": "WebAuthn verification failed"}, 400

    @blueprint.post("/register/options")
    def start_registration() -> RegistrationOptions:
        email = authorized_email()
        _json_object()
        return rp.start_registration(email, session_id=_session_id())

    @blueprint.post("/register")
    def finish_registration() -> CredentialIdentity:
        email = authorized_email()
        return rp.finish_registration(_json_object(), expected_email=email, session_id=_session_id())

    @blueprint.post("/authenticate/options")
    def start_authentication() -> AuthenticationOptions:
        email = _json_object().get("email")
        if not isinstance(email, str) or not 1 <= len(email) <= 320:
            abort(400, description="Expected an email string of 1 to 320 characters")
        return rp.start_authentication(email, session_id=_session_id())

    @blueprint.post("/authenticate")
    def finish_authentication() -> CredentialIdentity:
        identity = rp.finish_authentication(_json_object(), session_id=_session_id())
        on_sign_in(identity)
        return identity

    return blueprint
