from importlib import metadata

from django.core.exceptions import ImproperlyConfigured
from netbox.plugins import PluginConfig


def check_distribution_conflict():
    """
    "netbox-ping" (upstream) and "netbox-ping-ng" both install the ``netbox_ping`` package and overwrite each
    other's files, so refuse to start while both are installed. Metadata without an INSTALLER record (a stale
    ``*.egg-info`` in a source tree) is not an installation.
    """
    if any(dist.read_text('INSTALLER') is not None for dist in metadata.distributions(name='netbox-ping')):
        raise ImproperlyConfigured(
            'Both "netbox-ping" and "netbox-ping-ng" are installed. Run "pip uninstall -y netbox-ping netbox-ping-ng", '
            'then "pip install netbox-ping-ng".'
        )


class NetBoxPingConfig(PluginConfig):
    name = 'netbox_ping'
    verbose_name = 'NetBox Ping NG'
    description = 'Ping and discover IP addresses in NetBox'
    version = '3.0.0'
    author = 'Christian Rose'
    base_url = 'netbox-ping'
    min_version = '4.5.0'
    max_version = '4.7.99'
    default_settings = {
        # Max addresses a discovery may enumerate (4096 = IPv4 /20, IPv6 /116); hard ceiling 65536.
        'max_discovery_targets': 4096,
        # Concurrent probes over one SSH jumphost connection (keep below sshd MaxSessions).
        'ssh_max_sessions': 8,
        # If set, SSH jumphost key files must be inside this directory.
        'ssh_key_directory': '',
        # Retention (history trim, scan event pruning, "New" badge expiry). Opt-in: only True enables it.
        'housekeeping_enabled': False,
    }
    required_settings = []

    def ready(self):
        check_distribution_conflict()
        super().ready()
        from . import jobs    # noqa: F401
        from . import tables  # noqa: F401 — registers columns on core tables

        from django.db.models.signals import post_save, post_delete
        from .models import PluginSettings, PrefixSchedule
        from .signals import (
            on_plugin_settings_saved,
            on_prefix_schedule_saved,
            on_prefix_schedule_deleted,
        )
        post_save.connect(on_plugin_settings_saved, sender=PluginSettings)
        post_save.connect(on_prefix_schedule_saved, sender=PrefixSchedule)
        post_delete.connect(on_prefix_schedule_deleted, sender=PrefixSchedule)


config = NetBoxPingConfig
