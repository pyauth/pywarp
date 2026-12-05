"""Django REST Framework routes for WebAuthn registration and sign-in."""

from collections.abc import Callable
from secrets import token_urlsafe
from typing import Protocol

from django.contrib.sessions.backends.signed_cookies import SessionStore as CookieSessionStore
from django.core.exceptions import ImproperlyConfigured
from django.urls import URLPattern, path
from rest_framework import serializers
from rest_framework.authentication import SessionAuthentication
from rest_framework.decorators import api_view, authentication_classes, parser_classes, permission_classes
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from pywarp import CredentialIdentity, RelyingPartyManager, VerificationError


class _AuthenticationOptions(serializers.Serializer[dict[str, str]]):
    email = serializers.EmailField(max_length=254)


class SignInHandler(Protocol):
    """Application callback that establishes a login from the verified credential identity."""

    def __call__(self, request: Request, *, identity: CredentialIdentity) -> None: ...


def _credential_json(request: Request) -> dict[str, object]:
    data = request.data
    if not isinstance(data, dict):
        raise ValidationError("Expected a WebAuthn credential object.")
    return data


def _session_id(request: Request) -> str:
    session = request.session
    if isinstance(session, CookieSessionStore):
        raise ImproperlyConfigured("PyWARP needs a server-side Django session backend.")
    binding = session.setdefault("pywarp_binding", token_urlsafe(32))
    if not isinstance(binding, str) or not binding:
        raise ImproperlyConfigured("Invalid PyWARP binding in the Django session.")
    return binding


def ceremony_urls(
    manager: RelyingPartyManager,
    *,
    enrollment_email: Callable[[Request], str],
    on_sign_in: SignInHandler,
) -> list[URLPattern]:
    """Build four DRF POST routes for Django sessions, ready to mount with `include()`.

    `enrollment_email` authorizes enrollment for the authenticated user and returns
    their unique, verified email. After authentication, ``on_sign_in(request, identity=identity)``
    receives the verified ``CredentialIdentity`` so the application can establish its login session.
    Both callbacks may raise DRF's PermissionDenied to enforce the application's account policy.
    """

    def start_registration(request: Request) -> object:
        return manager.start_registration(enrollment_email(request), session_id=_session_id(request))

    def finish_registration(request: Request) -> object:
        return manager.finish_registration(
            _credential_json(request), expected_email=enrollment_email(request), session_id=_session_id(request)
        )

    def start_authentication(request: Request) -> object:
        data = _AuthenticationOptions(data=request.data)
        data.is_valid(raise_exception=True)
        return manager.start_authentication(data.validated_data["email"], session_id=_session_id(request))

    def finish_authentication(request: Request) -> object:
        identity = manager.finish_authentication(_credential_json(request), session_id=_session_id(request))
        on_sign_in(request, identity=identity)
        return identity

    def route(pattern: str, *, handle: Callable[[Request], object], enrollment: bool = False) -> URLPattern:
        @api_view(["POST"])
        @authentication_classes([SessionAuthentication])
        @permission_classes([IsAuthenticated] if enrollment else [AllowAny])
        @parser_classes([JSONParser])
        def endpoint(request: Request) -> Response:
            # SessionAuthentication only checks CSRF automatically for authenticated users.
            if not request.user.is_authenticated:
                SessionAuthentication().enforce_csrf(request)
            try:
                response = Response(handle(request))
            except VerificationError as exc:
                raise ValidationError("WebAuthn verification failed.") from exc
            response["Cache-Control"] = "no-store"
            return response

        return path(pattern, endpoint)

    return [
        route("register/options", handle=start_registration, enrollment=True),
        route("register", handle=finish_registration, enrollment=True),
        route("authenticate/options", handle=start_authentication),
        route("authenticate", handle=finish_authentication),
    ]
