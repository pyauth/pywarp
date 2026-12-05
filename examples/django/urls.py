from collections.abc import Iterator
from contextlib import contextmanager

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.models import User
from django.contrib.auth.views import LogoutView
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.urls import include, path
from django.views.generic import TemplateView
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.request import Request

from pywarp import RelyingPartyManager, VerifiedAssertion
from pywarp.django.backend import DjangoBackend
from pywarp.django.views import ceremony_urls

manager = RelyingPartyManager(
    "PyWARP Django demo",
    rp_id=settings.PYWARP_RP_ID,
    expected_origins=[settings.PYWARP_ORIGIN],
    credential_storage_backend=DjangoBackend(),
    require_user_verification=True,
    require_resident_key=True,
    new_accounts_only=True,
)


def enrollment_email(request: Request) -> str:
    if not isinstance(request.data, dict):
        raise ValidationError("Expected an email.")
    email = User.normalize_username(
        serializers.EmailField(max_length=150).run_validation(request.data.get("email"))
    ).lower()
    if User.objects.filter(Q(username__iexact=email) | Q(email__iexact=email)).exists():
        raise PermissionDenied("This email is already registered.")
    return email


@contextmanager
def signup_account(email: str) -> Iterator[None]:
    with transaction.atomic():
        try:
            User.objects.create_user(username=email, email=email)
        except IntegrityError as exc:
            raise PermissionDenied("This email is already registered.") from exc
        yield


def sign_in(request: Request, *, assertion: VerifiedAssertion) -> None:
    account = User.objects.filter(username=assertion["email"], is_active=True).first()
    if account is None:
        raise PermissionDenied("Account unavailable.")
    login(request, account, backend="django.contrib.auth.backends.ModelBackend")


urlpatterns = [
    path("", TemplateView.as_view(template_name="index.html")),
    path("logout/", LogoutView.as_view(), name="logout"),
    path(
        "webauthn/",
        include(
            ceremony_urls(
                manager, enrollment_email=enrollment_email, on_verified=sign_in, signup_account=signup_account
            )
        ),
    ),
]
