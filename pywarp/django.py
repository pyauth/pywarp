"""Django REST Framework views for WebAuthn registration and sign-in."""

from secrets import token_urlsafe

from django.contrib.auth import get_user_model, login
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.sessions.backends.signed_cookies import SessionStore as CookieSessionStore
from django.core.exceptions import ImproperlyConfigured, MultipleObjectsReturned, ObjectDoesNotExist
from django.urls import URLPattern, path
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework.authentication import SessionAuthentication
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from pywarp import RelyingPartyManager, VerificationError

from . import _django_schema as schemas


def _active_user(email: str) -> AbstractBaseUser:
    user_model = get_user_model()
    try:
        user = user_model._default_manager.get(**{user_model.get_email_field_name(): email})
    except (ObjectDoesNotExist, MultipleObjectsReturned) as exc:
        raise PermissionDenied("The credential must belong to one active account.") from exc
    if not user.is_active:
        raise PermissionDenied("The credential must belong to one active account.")
    return user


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

    def _account_email(self, request: Request) -> str:
        user = request.user
        if not isinstance(user, AbstractBaseUser):
            raise PermissionDenied("Registration requires a signed-in Django user.")
        email = user.serializable_value(user.get_email_field_name())
        if not isinstance(email, str) or not email or _active_user(email) != user:
            raise PermissionDenied("Registration requires an email belonging to the signed-in account.")
        return email


class StartRegistrationView(_RegistrationView):
    """Return credential creation options for the signed-in Django user."""

    schema = schemas._CeremonySchema(
        "WebAuthnRegistrationOptions",
        request=schemas.WebAuthnRegistrationRequest,
        response=schemas.WebAuthnRegistrationOptions,
    )

    def post(self, request: Request) -> Response:
        email = self._account_email(request)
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
                expected_email=self._account_email(request),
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
    """Verify the credential, find its active Django user by email and start a Django login session."""

    schema = schemas._CeremonySchema(
        "WebAuthnAuthentication",
        request=schemas.WebAuthnAuthenticationCredential,
        response=schemas.WebAuthnCredentialIdentity,
    )

    def post(self, request: Request) -> Response:
        identity = self.get_manager().finish_authentication(_credential_json(request), session_id=_session_id(request))
        login(request, _active_user(identity["email"]))
        return Response(identity)


def ceremony_urls(manager: RelyingPartyManager) -> list[URLPattern]:
    """Build four named DRF POST routes for Django sessions, ready to mount with ``include()``.

    Registration uses the signed-in user's Django email field. After verifying a credential,
    the sign-in route finds its active owner by email and calls Django's ``login()``.
    The application must verify email ownership and keep each enrolled address unique.

    Mount the individual view classes with ``as_view()`` to supply your own per-view DRF policies.
    """
    return [
        path(
            "register/options",
            StartRegistrationView.as_view(manager=manager),
            name="pywarp-start-registration",
        ),
        path(
            "register",
            FinishRegistrationView.as_view(manager=manager),
            name="pywarp-finish-registration",
        ),
        path(
            "authenticate/options", StartAuthenticationView.as_view(manager=manager), name="pywarp-start-authentication"
        ),
        path(
            "authenticate",
            FinishAuthenticationView.as_view(manager=manager),
            name="pywarp-finish-authentication",
        ),
    ]
