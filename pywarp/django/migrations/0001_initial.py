import django.db.models.deletion
from django.db import migrations, models

import pywarp.django.models


class Migration(migrations.Migration):
    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="Account",
            fields=[
                ("email", models.CharField(max_length=254, primary_key=True, serialize=False)),
                ("user_handle", models.BinaryField(default=pywarp.django.models.new_user_handle)),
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
                ("account", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="pywarp.account")),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(
                        fields=("account", "credential_id"), name="pywarp_account_credential_unique"
                    )
                ],
            },
        ),
    ]
