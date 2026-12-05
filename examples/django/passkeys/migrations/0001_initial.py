import django.db.models.deletion
from django.db import migrations, models

from passkeys.models import new_user_handle


class Migration(migrations.Migration):
    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="Account",
            fields=[
                ("email", models.CharField(max_length=254, primary_key=True, serialize=False)),
                ("user_handle", models.BinaryField(default=new_user_handle)),
            ],
        ),
        migrations.CreateModel(
            name="PendingChallenge",
            fields=[
                ("value", models.BinaryField(primary_key=True, serialize=False)),
                ("session_binding", models.BinaryField()),
                ("purpose", models.CharField(max_length=16)),
                ("email", models.CharField(max_length=254)),
                ("credential_ids", models.JSONField()),
                ("user_handle", models.BinaryField(null=True)),
                ("require_user_verification", models.BooleanField(db_default=False, default=False)),
                ("expires_at", models.DateTimeField(db_index=True)),
            ],
        ),
        migrations.CreateModel(
            name="EnrolledCredential",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("credential_id", models.BinaryField()),
                ("public_key", models.BinaryField()),
                ("sign_count", models.PositiveBigIntegerField()),
                ("account", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="passkeys.account")),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(fields=("account", "credential_id"), name="passkeys_account_key_unique")
                ],
            },
        ),
    ]
