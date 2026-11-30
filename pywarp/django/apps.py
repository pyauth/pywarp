from django.apps import AppConfig


class PywarpConfig(AppConfig):
    """Register PyWARP's credential and challenge models with Django."""

    name = "pywarp.django"
    label = "pywarp"
    default_auto_field = "django.db.models.BigAutoField"
