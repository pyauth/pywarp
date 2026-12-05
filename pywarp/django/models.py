from secrets import token_bytes

from django.db import models


def new_user_handle() -> bytes:
    """Generate a stable, opaque WebAuthn account handle when an account is enrolled."""
    return token_bytes(32)


class Account(models.Model):
    """WebAuthn account keyed by the enrollment email established by the application."""

    email = models.CharField(max_length=254, primary_key=True)
    user_handle = models.BinaryField(default=new_user_handle)


class EnrolledCredential(models.Model):
    """One credential belonging to an account, with its current signature counter."""

    account = models.ForeignKey(Account, on_delete=models.CASCADE)
    credential_id = models.BinaryField()
    public_key = models.BinaryField()
    sign_count = models.PositiveBigIntegerField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["account", "credential_id"], name="pywarp_account_credential_unique")
        ]


class PendingChallenge(models.Model):
    """One pending ceremony with its immutable account and credential snapshot."""

    value = models.BinaryField(primary_key=True)
    session_binding = models.BinaryField()
    purpose = models.CharField(max_length=16)
    email = models.CharField(max_length=254)
    credential_ids = models.JSONField()
    user_handle = models.BinaryField(null=True)
    require_user_verification = models.BooleanField(default=False, db_default=False)
    expires_at = models.DateTimeField(db_index=True)
