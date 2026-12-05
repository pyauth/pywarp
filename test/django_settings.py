import sys
from pathlib import Path

SECRET_KEY = "local-django-test-settings"
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions"]
demo = Path(__file__).resolve().parents[1] / "examples" / "django"
if demo.is_dir():
    sys.path.insert(0, str(demo))
    INSTALLED_APPS.append("passkeys")
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
ROOT_URLCONF = "test_django"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
USE_TZ = True
