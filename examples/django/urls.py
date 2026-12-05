from secrets import token_urlsafe

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.models import User
from django.contrib.auth.views import LogoutView
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.urls import path
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect
from django.views.generic import TemplateView
from rest_framework import serializers
from rest_framework.exceptions import APIException, PermissionDenied, ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

from pywarp import RelyingPartyManager, VerificationError
from pywarp.django.backend import DjangoBackend

backend = DjangoBackend()
manager = RelyingPartyManager(
    "PyWARP Django demo",
    rp_id=settings.PYWARP_RP_ID,
    expected_origins=[settings.PYWARP_ORIGIN],
    credential_storage_backend=backend,
)


class EmailTaken(APIException):
    status_code = 409
    default_detail = "This email is already registered. Sign in with your security key or Touch ID."


def email_from(request: Request) -> str:
    if not isinstance(request.data, dict):
        raise ValidationError({"detail": "Enter an email address."})
    email = serializers.EmailField(max_length=150).run_validation(request.data.get("email"))
    return User.normalize_username(email).lower()


def session_id(request: Request) -> str:
    return request.session.setdefault("pywarp_binding", token_urlsafe(32))


@method_decorator(csrf_protect, name="dispatch")
class Passkeys(ViewSet):
    parser_classes = [JSONParser]

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, VerificationError):
            exc = ValidationError({"detail": "Passkey verification failed. Start again."})
        return super().handle_exception(exc)

    def register_options(self, request: Request) -> Response:
        email = email_from(request)
        if User.objects.filter(Q(username__iexact=email) | Q(email__iexact=email)).exists():
            raise EmailTaken()
        options = manager.get_registration_options(
            email, session_id=session_id(request), require_user_verification=True
        )
        if options["excludeCredentials"]:
            raise EmailTaken()
        return Response(options)

    def register(self, request: Request) -> Response:
        email = email_from(request)
        with transaction.atomic():
            try:
                # Django's unique username lets one competing signup claim the email.
                user = User.objects.create_user(username=email, email=email)
            except IntegrityError as exc:
                raise EmailTaken() from exc
            if User.objects.exclude(pk=user.pk).filter(Q(username__iexact=email) | Q(email__iexact=email)).exists():
                raise EmailTaken()
            if backend.get_credential_ids_for_user(email):
                raise EmailTaken()
            result = manager.register(
                request.data,
                email=email,
                session_id=session_id(request),
                require_user_verification=True,
            )
        return Response(result)

    def authenticate_options(self, request: Request) -> Response:
        email = email_from(request)
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            raise ValidationError({"detail": "No passkey is registered for this email."})
        return Response(
            manager.get_authentication_options(
                email, session_id=session_id(request), credential_ids=ids, require_user_verification=True
            )
        )

    def authenticate(self, request: Request) -> Response:
        result = manager.verify(request.data, session_id=session_id(request), require_user_verification=True)
        user = User.objects.filter(username=result["email"], is_active=True).first()
        if user is None:
            raise PermissionDenied("Account unavailable.")
        login(request, user)
        return Response(result)


urlpatterns = [
    path("", TemplateView.as_view(template_name="index.html")),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("webauthn/register/options", Passkeys.as_view({"post": "register_options"})),
    path("webauthn/register", Passkeys.as_view({"post": "register"})),
    path("webauthn/authenticate/options", Passkeys.as_view({"post": "authenticate_options"})),
    path("webauthn/authenticate", Passkeys.as_view({"post": "authenticate"})),
]
