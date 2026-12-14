from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import migrations, models


class Migration(migrations.Migration):
    """Nullable overrides of PLUGINS_CONFIG; NULL keeps the configured behaviour, so no data is written."""

    dependencies = [
        ("netbox_ping", "0020_pluginsettings_email_digest_since"),
    ]

    operations = [
        migrations.AddField(
            model_name="pluginsettings",
            name="max_discovery_targets",
            field=models.PositiveIntegerField(
                blank=True,
                null=True,
                validators=[MinValueValidator(1), MaxValueValidator(65536)],
                verbose_name="Maximum discovery targets",
            ),
        ),
        migrations.AddField(
            model_name="pluginsettings",
            name="ssh_max_sessions",
            field=models.PositiveSmallIntegerField(
                blank=True,
                null=True,
                validators=[MinValueValidator(1), MaxValueValidator(256)],
                verbose_name="Maximum SSH sessions",
            ),
        ),
        migrations.AddField(
            model_name="pluginsettings",
            name="housekeeping_enabled",
            field=models.BooleanField(blank=True, null=True, verbose_name="Enable housekeeping"),
        ),
    ]
