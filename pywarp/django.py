"""Django REST Framework views for WebAuthn registration and sign-in."""

from collections.abc import Callable
from secrets import token_urlsafe
from typing import Protocol

from django.contrib.sessions.backends.signed_cookies import SessionStore as CookieSessionStore
from django.core.exceptions import ImproperlyConfigured
from django.urls import URLPattern, path
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework.authentication import SessionAuthentication
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from pywarp import CredentialIdentity, RelyingPartyManager, VerificationError

from . import _django_schema as schemas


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


@method_decorator(never_cache, name="dispatch")
class _CeremonyView(APIView):
    authentication_classes = [SessionAuthentication]
    permission_classes = [AllowAny]
    parser_classes = [JSONParser]
    manager: RelyingPartyManager | None = None

    def get_manager(self) -> RelyingPartyManager:
        if self.manager is None:
            raise ImproperlyConfigured("Supply a RelyingPartyManager when mounting the WebAuthn view.")
        return self.manager

    def check_permissions(self, request: Request) -> None:
        super().check_permissions(request)
        # DRF's built-in session authenticator already checks CSRF when it authenticates a user.
        # Anonymous sign-in and other authentication policies must also protect the browser session.
        if type(request.successful_authenticator) is not SessionAuthentication:
            SessionAuthentication().enforce_csrf(request)

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, VerificationError):
            exc = ValidationError("WebAuthn verification failed.")
        return super().handle_exception(exc)


class _RegistrationView(_CeremonyView):
    permission_classes = [IsAuthenticated]

    def enrollment_email(self, request: Request) -> str:
        raise ImproperlyConfigured("Supply enrollment_email to authorize WebAuthn registration.")


class StartRegistrationView(_RegistrationView):
    """Return credential creation options for the account authorized by ``enrollment_email(request)``."""

    schema = schemas._CeremonySchema(
        "WebAuthnRegistrationOptions",
        request=schemas.WebAuthnRegistrationRequest,
        response=schemas.WebAuthnRegistrationOptions,
    )

    def post(self, request: Request) -> Response:
        email = self.enrollment_email(request)
        return Response(self.get_manager().start_registration(email, session_id=_session_id(request)))


class FinishRegistrationView(_RegistrationView):
    """Verify the browser credential for the authorized account and return its credential identity."""

    schema = schemas._CeremonySchema(
        "WebAuthnRegistration",
        request=schemas.WebAuthnRegistrationCredential,
        response=schemas.WebAuthnCredentialIdentity,
    )

    def post(self, request: Request) -> Response:
        return Response(
            self.get_manager().finish_registration(
                _credential_json(request),
                expected_email=self.enrollment_email(request),
                session_id=_session_id(request),
            )
        )


class StartAuthenticationView(_CeremonyView):
    """Accept an email and return credential request options tied to the browser session."""

    schema = schemas._CeremonySchema(
        "WebAuthnAuthenticationOptions",
        request=schemas.WebAuthnAuthenticationRequest,
        response=schemas.WebAuthnAuthenticationOptions,
    )

    def post(self, request: Request) -> Response:
        data = schemas.WebAuthnAuthenticationRequest(data=request.data)
        data.is_valid(raise_exception=True)
        return Response(
            self.get_manager().start_authentication(data.validated_data["email"], session_id=_session_id(request))
        )


class FinishAuthenticationView(_CeremonyView):
    """Verify the signed browser assertion and pass the resulting identity to the application's sign-in callback."""

    schema = schemas._CeremonySchema(
        "WebAuthnAuthentication",
        request=schemas.WebAuthnAuthenticationCredential,
        response=schemas.WebAuthnCredentialIdentity,
    )

    def on_sign_in(self, request: Request, *, identity: CredentialIdentity) -> None:
        raise ImproperlyConfigured("Supply on_sign_in to establish a Django login.")

    def post(self, request: Request) -> Response:
        identity = self.get_manager().finish_authentication(_credential_json(request), session_id=_session_id(request))
        self.on_sign_in(request, identity=identity)
        return Response(identity)


def ceremony_urls(
    manager: RelyingPartyManager,
    *,
    enrollment_email: Callable[[Request], str],
    on_sign_in: SignInHandler,
) -> list[URLPattern]:
    """Build four named DRF POST routes for Django sessions, ready to mount with ``include()``.

    Both registration routes call ``enrollment_email(request)`` to authorize enrollment and get
    the account's unique, verified email. After authentication, ``on_sign_in(request, identity=identity)``
    receives the verified ``CredentialIdentity`` so the application can establish its login session.
    Both callbacks may raise DRF's PermissionDenied to enforce the application's account policy.

    Mount the individual view classes with ``as_view()`` to supply your own per-view DRF policies.
    """
    return [
        path(
            "register/options",
            StartRegistrationView.as_view(manager=manager, enrollment_email=enrollment_email),
            name="pywarp-start-registration",
        ),
        path(
            "register",
            FinishRegistrationView.as_view(manager=manager, enrollment_email=enrollment_email),
            name="pywarp-finish-registration",
        ),
        path(
            "authenticate/options", StartAuthenticationView.as_view(manager=manager), name="pywarp-start-authentication"
        ),
        path(
            "authenticate",
            FinishAuthenticationView.as_view(manager=manager, on_sign_in=on_sign_in),
            name="pywarp-finish-authentication",
        ),
    ]
