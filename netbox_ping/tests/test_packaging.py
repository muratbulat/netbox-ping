"""Distribution identity and the refusal to run next to the upstream distribution."""

from importlib import metadata
from unittest import mock

from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase

from netbox_ping import NetBoxPingConfig, check_distribution_conflict


def installed(installer):
    return mock.Mock(read_text=mock.Mock(return_value=installer))


class PackagingTest(SimpleTestCase):
    def test_identity(self):
        self.assertEqual(
            (NetBoxPingConfig.name, NetBoxPingConfig.verbose_name, NetBoxPingConfig.version, NetBoxPingConfig.base_url),
            ("netbox_ping", "NetBox Ping NG", "3.1.0", "netbox-ping"),
        )

    def test_upstream_distribution_is_refused(self):
        with mock.patch.object(metadata, "distributions", return_value=[installed("pip\n")]) as distributions:
            with self.assertRaisesMessage(ImproperlyConfigured, "pip uninstall"):
                check_distribution_conflict()
        distributions.assert_called_once_with(name="netbox-ping")

    def test_stale_source_tree_metadata_is_ignored(self):
        with mock.patch.object(metadata, "distributions", return_value=[installed(None)]):
            check_distribution_conflict()
