from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.contrib.auth.views import LoginView, LogoutView
from django.urls import include, path
from django.views.generic import TemplateView
from rest_framework.exceptions import PermissionDenied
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
)


def enrollment_email(request: Request) -> str:
    # The operator provisions Django's unique username as the account's verified email.
    return request.user.get_username()


def sign_in(request: Request, *, assertion: VerifiedAssertion) -> None:
    account = get_user_model().objects.filter(username=assertion["email"], is_active=True).first()
    if account is None:
        raise PermissionDenied("Account unavailable.")
    login(request, account, backend="django.contrib.auth.backends.ModelBackend")


urlpatterns = [
    path("", TemplateView.as_view(template_name="index.html")),
    path("login/", LoginView.as_view(template_name="login.html"), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("webauthn/", include(ceremony_urls(manager, enrollment_email=enrollment_email, on_verified=sign_in))),
]
