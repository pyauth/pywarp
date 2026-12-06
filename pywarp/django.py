"""Django JSON endpoints for registering WebAuthn credentials and signing in."""

import json
from collections.abc import Callable
from functools import wraps
from secrets import token_urlsafe

from django.contrib.auth import login
from django.contrib.auth.models import User
from django.core.exceptions import BadRequest, PermissionDenied, ValidationError
from django.forms import EmailField
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import URLPattern, path
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_POST

from pywarp import RelyingPartyManager, VerificationError


def _json_object(request: HttpRequest) -> dict[str, object]:
    try:
        body = json.loads(request.body)
    except (ValueError, RecursionError) as exc:
        raise BadRequest("Expected a JSON object.") from exc
    if not isinstance(body, dict):
        raise BadRequest("Expected a JSON object.")
    return body


def _session_id(request: HttpRequest) -> str:
    # The default Django session holds the same binding across the start and finish requests.
    binding: str = request.session.setdefault("pywarp_binding", token_urlsafe(32))
    return binding


def _registration_email(request: HttpRequest) -> str:
    # The application has verified that this email belongs to one account.
    if not request.user.is_authenticated or not request.user.email:
        raise PermissionDenied("Sign in with an account that has an email address.")
    return request.user.email


def _json_post(handler: Callable[[HttpRequest], JsonResponse]) -> Callable[[HttpRequest], HttpResponse]:
    @never_cache
    @require_POST
    @csrf_protect
    @wraps(handler)
    def view(request: HttpRequest) -> JsonResponse:
        if request.content_type != "application/json" and request.body:
            return JsonResponse({"detail": "Expected application/json."}, status=415)
        try:
            return handler(request)
        except BadRequest as exc:
            return JsonResponse({"detail": str(exc)}, status=400)
        except PermissionDenied as exc:
            return JsonResponse({"detail": str(exc)}, status=403)
        except VerificationError:
            return JsonResponse({"detail": "WebAuthn verification failed."}, status=400)

    return view


def ceremony_urls(manager: RelyingPartyManager) -> list[URLPattern]:
    """Build four named JSON POST routes for Django's default User and server-side sessions.

    Mount the routes with ``include()`` and send Django's CSRF token with each POST.
    Registration uses the signed-in user's email. Sign-in verifies the browser response,
    then logs in the active user who owns that email. Applications must verify email
    ownership and keep each enrolled address unique.
    """

    @_json_post
    def start_registration(request: HttpRequest) -> JsonResponse:
        email = _registration_email(request)
        return JsonResponse(manager.start_registration(email, session_id=_session_id(request)))

    @_json_post
    def finish_registration(request: HttpRequest) -> JsonResponse:
        email = _registration_email(request)
        return JsonResponse(
            manager.finish_registration(_json_object(request), expected_email=email, session_id=_session_id(request))
        )

    @_json_post
    def start_authentication(request: HttpRequest) -> JsonResponse:
        try:
            email = EmailField(max_length=254).clean(_json_object(request).get("email"))
        except ValidationError as exc:
            raise BadRequest("Enter a valid email address.") from exc
        return JsonResponse(manager.start_authentication(email, session_id=_session_id(request)))

    @_json_post
    def finish_authentication(request: HttpRequest) -> JsonResponse:
        identity = manager.finish_authentication(_json_object(request), session_id=_session_id(request))
        try:
            user = User.objects.get(email=identity["email"])
        except (User.DoesNotExist, User.MultipleObjectsReturned):
            user = None
        if user is None or not user.is_active:
            raise PermissionDenied("Account unavailable.")
        login(request, user)
        return JsonResponse(identity)

    return [
        path("register/options", start_registration, name="pywarp-start-registration"),
        path("register", finish_registration, name="pywarp-finish-registration"),
        path("authenticate/options", start_authentication, name="pywarp-start-authentication"),
        path("authenticate", finish_authentication, name="pywarp-finish-authentication"),
    ]
