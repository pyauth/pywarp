from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("pywarp", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="pendingchallenge",
            name="require_user_verification",
            field=models.BooleanField(db_default=False, default=False),
        ),
    ]
