"""Migration state checks."""

from datetime import timedelta
from io import StringIO

from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase
from django.utils import timezone

from netbox_ping.models import PluginSettings, ScanEvent

UPSTREAM = "0019_pluginsettings_discover_inherit_vrf_from_prefix_and_more"
LATEST = "0020_pluginsettings_email_digest_since"


class MigrationStateTest(TransactionTestCase):
    def test_no_missing_migrations(self):
        out = StringIO()
        try:
            call_command("makemigrations", "netbox_ping", check=True, dry_run=True, stdout=out)
        except SystemExit:
            self.fail(f"Model changes without migration:\n{out.getvalue()}")

    def test_leaf_migration(self):
        executor = MigrationExecutor(connection)
        self.assertEqual(executor.loader.graph.leaf_nodes("netbox_ping"), [("netbox_ping", LATEST)])

    def test_upgrade_from_the_2_7_0_schema(self):
        """Settings and events written at 0019 survive; a running digest continues, the history stays unsent."""
        self.addCleanup(call_command, "migrate", "netbox_ping", verbosity=0)
        call_command("migrate", "netbox_ping", UPSTREAM, verbosity=0)
        old = MigrationExecutor(connection).loader.project_state([("netbox_ping", UPSTREAM)]).apps
        sent = timezone.now() - timedelta(hours=3)
        old.get_model("netbox_ping", "PluginSettings").objects.update_or_create(
            pk=1,
            defaults={"ping_count": 4, "email_notifications_enabled": True, "email_last_digest_sent": sent},
        )
        old.get_model("netbox_ping", "ScanEvent").objects.create(event_type="ip_went_down")
        call_command("migrate", "netbox_ping", verbosity=0)
        settings = PluginSettings.load()
        self.assertEqual((settings.ping_count, settings.email_digest_since), (4, sent))
        self.assertFalse(ScanEvent.objects.get().digest_sent)
