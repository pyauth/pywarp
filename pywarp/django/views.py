from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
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

from pywarp import RelyingPartyManager, VerificationError, VerifiedAssertion


class _AuthenticationOptions(serializers.Serializer[dict[str, str]]):
    email = serializers.EmailField(max_length=254)


class VerifiedCallback(Protocol):
    """Application hook for establishing a login following WebAuthn verification."""

    def __call__(self, request: Request, *, assertion: VerifiedAssertion) -> None: ...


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
    on_verified: VerifiedCallback,
    signup_account: Callable[[str], AbstractContextManager[None]] | None = None,
) -> list[URLPattern]:
    """Build four DRF POST routes for Django sessions, ready to mount with `include()`.

    `enrollment_email` authorizes enrollment for the authenticated user and returns
    their unique, verified email. `on_verified` receives the verified account and
    credential after sign-in. The host application's account policy applies in both
    callbacks, which may raise DRF's PermissionDenied.

    For anonymous registration, configure the manager with ``new_accounts_only=True``
    and supply ``signup_account``. The application must then validate the requested
    email in ``enrollment_email``. Its signup context manager must claim a new
    account and commit it together with the credential, rolling both back on failure.
    """
    if signup_account is not None and not manager.new_accounts_only:
        raise ImproperlyConfigured("Anonymous signup requires a manager configured with new_accounts_only=True.")

    def registration_options(request: Request) -> object:
        return manager.get_registration_options(enrollment_email(request), session_id=_session_id(request))

    def register(request: Request) -> object:
        email = enrollment_email(request)
        credential = _credential_json(request)
        binding = _session_id(request)
        with signup_account(email) if signup_account is not None else nullcontext():
            return manager.register(credential, email=email, session_id=binding)

    def authentication_options(request: Request) -> object:
        data = _AuthenticationOptions(data=request.data)
        data.is_valid(raise_exception=True)
        return manager.get_authentication_options(data.validated_data["email"], session_id=_session_id(request))

    def authenticate(request: Request) -> object:
        result = manager.verify(_credential_json(request), session_id=_session_id(request))
        on_verified(request, assertion=result)
        return result

    def route(pattern: str, *, handle: Callable[[Request], object], enrollment: bool = False) -> URLPattern:
        @api_view(["POST"])
        @authentication_classes([SessionAuthentication])
        @permission_classes([IsAuthenticated] if enrollment and signup_account is None else [AllowAny])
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
        route("register/options", handle=registration_options, enrollment=True),
        route("register", handle=register, enrollment=True),
        route("authenticate/options", handle=authentication_options),
        route("authenticate", handle=authenticate),
    ]
