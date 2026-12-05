from django.apps import AppConfig


class PasskeysConfig(AppConfig):
    """Register the example's credential and challenge models with Django."""

    name = "passkeys"
    # Preserve the example's existing migration history and database table names.
    label = "pywarp"
    default_auto_field = "django.db.models.BigAutoField"
