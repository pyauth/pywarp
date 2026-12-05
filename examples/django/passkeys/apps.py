from django.apps import AppConfig


class PasskeysConfig(AppConfig):
    """Register the example's credential and challenge models with Django."""

    name = "passkeys"
    default_auto_field = "django.db.models.BigAutoField"
