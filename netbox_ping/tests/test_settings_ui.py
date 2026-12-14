"""Overrides of PLUGINS_CONFIG made on the Settings page."""

from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

from netbox_ping import runtime, utils
from netbox_ping.forms import PluginSettingsForm
from netbox_ping.models import PingHistory, PluginSettings

from .base import PingTestCase, make_history, make_ip

CONFIG = {
    "netbox_ping": {
        "max_discovery_targets": 512,
        "ssh_max_sessions": 3,
        "housekeeping_enabled": False,
        "ssh_key_directory": "/synthetic/keys",
    }
}


def post_data(settings, user, **changes):
    """What the browser would submit for the page as rendered, plus ``changes``."""
    form = PluginSettingsForm(instance=settings, user=user)
    data = {}
    for bound in form:
        value = bound.value()
        if value is None or value is False or bound.field.disabled:
            continue
        data[bound.html_name] = "on" if value is True else value
    data.update(changes)
    return data


@override_settings(PLUGINS_CONFIG=CONFIG)
class RuntimeSettingsTest(PingTestCase):
    def save(self, superuser=True, **changes):
        self.user.is_superuser = superuser
        self.user.save()
        if not superuser:
            self.grant("netbox_ping.view_pluginsettings", "netbox_ping.change_pluginsettings")
        data = post_data(PluginSettings.load(), self.user, **changes)
        return self.client.post(reverse("plugins:netbox_ping:settings"), data)

    def stored(self):
        return PluginSettings.objects.values_list(
            "max_discovery_targets",
            "ssh_max_sessions",
            "housekeeping_enabled",
        ).get(pk=1)

    def test_configuration_is_inherited_until_overridden(self):
        PluginSettings.load()
        self.assertEqual(self.stored(), (None, None, None))
        self.assertEqual(runtime.max_discovery_targets(), 512)
        self.assertEqual(runtime.ssh_max_sessions(), 3)
        self.assertIs(runtime.housekeeping_enabled(), False)

    def test_unrelated_save_stores_no_override(self):
        self.assertEqual(self.save(ping_count="3").status_code, 302)
        self.assertEqual(PluginSettings.load().ping_count, 3)
        self.assertEqual(self.stored(), (None, None, None))

    def test_override_applies_and_can_be_cleared(self):
        self.assertEqual(self.save(max_discovery_targets="1024", ssh_max_sessions="5").status_code, 302)
        self.assertEqual(utils.get_max_discovery_targets(), 1024)
        self.assertEqual(utils._session_workers(100, object()), 5)
        self.assertEqual(self.save(max_discovery_targets="", ssh_max_sessions="").status_code, 302)
        self.assertEqual(self.stored()[:2], (None, None))
        self.assertEqual(utils.get_max_discovery_targets(), 512)
        self.assertEqual(utils._session_workers(100, object()), 3)

    def test_limits_are_validated(self):
        for field, value in (
            ("max_discovery_targets", "65537"),
            ("max_discovery_targets", "0"),
            ("ssh_max_sessions", "257"),
            ("ssh_max_sessions", "0"),
        ):
            response = self.save(**{field: value})
            self.assertEqual(response.status_code, 200, (field, value))
            self.assertIn(field, response.context["form"].errors)
        self.assertEqual(self.stored(), (None, None, None))

    def test_enabling_housekeeping_requires_confirmation(self):
        response = self.save(housekeeping_enabled="True")
        self.assertIn("confirm_housekeeping", response.context["form"].errors)
        self.assertIs(runtime.housekeeping_enabled(), False)
        self.assertEqual(self.save(housekeeping_enabled="True", confirm_housekeeping="on").status_code, 302)
        self.assertIs(runtime.housekeeping_enabled(), True)
        # Staying enabled needs no new confirmation; disabling never does.
        self.assertEqual(self.save(ping_count="4").status_code, 302)
        self.assertEqual(self.save(housekeeping_enabled="False").status_code, 302)
        self.assertIs(runtime.housekeeping_enabled(), False)

    def test_returning_to_an_enabled_configuration_requires_confirmation(self):
        PluginSettings.load()
        PluginSettings.objects.filter(pk=1).update(housekeeping_enabled=False)
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": True}}):
            response = self.save(housekeeping_enabled="")
            self.assertIn("confirm_housekeeping", response.context["form"].errors)
            self.assertIs(runtime.housekeeping_enabled(), False)

    def test_saving_deletes_nothing(self):
        ip = make_ip("192.0.2.1/24")
        for _ in range(3):
            make_history(ip)
        with patch("netbox_ping.jobs.ScheduleRecoveryJob._housekeeping") as housekeeping:
            with self.captureOnCommitCallbacks(execute=True):
                self.save(housekeeping_enabled="True", confirm_housekeeping="on", ping_history_max_records="1")
        housekeeping.assert_not_called()
        self.assertEqual(PingHistory.objects.count(), 3)

    def test_only_superusers_change_overrides(self):
        PluginSettings.load()
        PluginSettings.objects.filter(pk=1).update(max_discovery_targets=128)
        response = self.save(
            superuser=False,
            max_discovery_targets="4096",
            housekeeping_enabled="True",
            confirm_housekeeping="on",
            ping_count="3",
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.stored(), (128, None, None))

    def test_request_without_the_fields_keeps_overrides(self):
        PluginSettings.load()
        PluginSettings.objects.filter(pk=1).update(ssh_max_sessions=6, housekeeping_enabled=False)
        self.user.is_superuser = True
        self.user.save()
        data = post_data(PluginSettings.load(), self.user)
        for name in PluginSettingsForm.RUNTIME_FIELDS:
            data.pop(name, None)
        self.assertEqual(self.client.post(reverse("plugins:netbox_ping:settings"), data).status_code, 302)
        self.assertEqual(self.stored(), (None, 6, False))

    def test_key_directory_status_is_for_superusers_and_hides_the_path(self):
        url = reverse("plugins:netbox_ping:settings")
        self.grant("netbox_ping.view_pluginsettings")
        self.assertNotContains(self.client.get(url), "ssh-key-directory")
        self.user.is_superuser = True
        self.user.save()
        response = self.client.get(url)
        self.assertContains(response, "ssh-key-directory")
        self.assertNotContains(response, "/synthetic/keys")
