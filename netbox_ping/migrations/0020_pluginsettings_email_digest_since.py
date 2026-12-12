from datetime import timedelta

from django.db import migrations, models
from django.utils import timezone


def keep_running_digests(apps, schema_editor):
    """
    Installations that already send digests continue from their last delivery (or one interval back, if none was
    delivered yet). Everyone else gets a boundary when notifications are switched on.
    """
    PluginSettings = apps.get_model('netbox_ping', 'PluginSettings')
    for settings in PluginSettings.objects.filter(email_notifications_enabled=True, email_digest_since__isnull=True):
        since = settings.email_last_digest_sent or (
            timezone.now() - timedelta(minutes=settings.email_digest_interval or 1440)
        )
        PluginSettings.objects.filter(pk=settings.pk).update(email_digest_since=since)


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_ping', '0019_pluginsettings_discover_inherit_vrf_from_prefix_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='pluginsettings',
            name='email_digest_since',
            field=models.DateTimeField(
                blank=True,
                editable=False,
                null=True,
                verbose_name='Digest Events Since',
            ),
        ),
        migrations.RunPython(keep_running_digests, migrations.RunPython.noop),
    ]
