"""
Effective values of the options that PLUGINS_CONFIG provides and the Settings page may override.

An override stored on PluginSettings wins; ``None`` means "inherit PLUGINS_CONFIG". Values are read on every
call, so web processes and workers apply a change without a restart. (The module is not called ``config``:
``netbox_ping.config`` is the PluginConfig class.)
"""

from django.conf import settings as django_settings

#: Default discovery limit in addresses (IPv4 /20, IPv6 /116).
DEFAULT_MAX_DISCOVERY_TARGETS = 4096
#: Absolute ceiling, applied even if a larger value is configured.
HARD_MAX_DISCOVERY_TARGETS = 65536
DEFAULT_SSH_MAX_SESSIONS = 8
#: Highest override accepted by the Settings page (the ping worker ceiling).
MAX_SSH_SESSIONS_OVERRIDE = 256


def _configured(name, default):
    config = (getattr(django_settings, "PLUGINS_CONFIG", None) or {}).get("netbox_ping") or {}
    return config.get(name, default)


def _override(name):
    # Deliberately no fallback on database errors: inheriting could switch retention on against an override.
    from .models import PluginSettings

    return PluginSettings.objects.filter(pk=1).values_list(name, flat=True).first()


def inherited_max_discovery_targets():
    raw = _configured("max_discovery_targets", DEFAULT_MAX_DISCOVERY_TARGETS)
    try:
        value = DEFAULT_MAX_DISCOVERY_TARGETS if isinstance(raw, bool) else int(raw)
    except (TypeError, ValueError):
        value = DEFAULT_MAX_DISCOVERY_TARGETS
    if value < 1:
        value = DEFAULT_MAX_DISCOVERY_TARGETS
    return min(value, HARD_MAX_DISCOVERY_TARGETS)


def inherited_ssh_max_sessions():
    try:
        value = int(_configured("ssh_max_sessions", DEFAULT_SSH_MAX_SESSIONS))
    except (TypeError, ValueError):
        value = DEFAULT_SSH_MAX_SESSIONS
    return max(1, value)


def inherited_housekeeping_enabled():
    """Only a literal True counts, so a typo keeps the data."""
    return _configured("housekeeping_enabled", False) is True


def max_discovery_targets():
    value = _override("max_discovery_targets")
    if value is None:
        return inherited_max_discovery_targets()
    return max(1, min(value, HARD_MAX_DISCOVERY_TARGETS))


def ssh_max_sessions():
    value = _override("ssh_max_sessions")
    if value is None:
        return inherited_ssh_max_sessions()
    return max(1, min(value, MAX_SSH_SESSIONS_OVERRIDE))


def housekeeping_enabled():
    value = _override("housekeeping_enabled")
    return inherited_housekeeping_enabled() if value is None else value is True
