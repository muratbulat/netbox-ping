"""Shared helpers. Synthetic data only; no test may execute ping/ssh/DNS."""

from unittest.mock import patch

from django.test import override_settings
from netaddr import IPNetwork

from core.models import Job, ObjectType
from ipam.models import VRF, IPAddress, Prefix
from users.models import ObjectPermission, User
from utilities.permissions import resolve_permission_type
from utilities.testing import TestCase

from netbox_ping import utils
from netbox_ping.models import PingHistory, PingResult, PluginSettings

UP = utils.PingOutcome.UP
DOWN = utils.PingOutcome.DOWN
ERROR = utils.PingOutcome.ERROR


def _forbidden(*args, **kwargs):
    raise AssertionError("Test attempted a real network/process operation")


class FakePing:
    """Thread-safe stand-in for ping_host: ``outcomes`` maps address -> PingOutcome, else ``default``."""

    def __init__(self):
        self.default = DOWN
        self.outcomes = {}
        self.calls = []

    def __call__(self, ip, count=2, timeout=1, ssh_socket=None, ssh_target=None, *, session=None):
        self.calls.append(str(ip))
        outcome = self.outcomes.get(str(ip), self.default)
        return {
            "is_reachable": outcome is UP,
            "response_time_ms": 1.5 if outcome is UP else None,
            "outcome": outcome,
            "error": "synthetic failure" if outcome.is_failure else "",
        }


class NoNetworkMixin:
    def setUp(self):
        super().setUp()
        self.ping = FakePing()
        for target, kwargs in (
            ("netbox_ping.utils.ping_host", {"new": self.ping}),
            ("netbox_ping.utils.resolve_dns_detailed", {"return_value": utils.DnsResult(utils.DnsStatus.NXDOMAIN)}),
            ("netbox_ping.utils.ssh_session", {"side_effect": utils.SSHTransportError("synthetic")}),
            ("subprocess.run", {"side_effect": _forbidden}),
            ("subprocess.Popen", {"side_effect": _forbidden}),
            ("netbox_ping.utils._resolve_with_socket", {"side_effect": _forbidden}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)


@override_settings(EXEMPT_VIEW_PERMISSIONS=[])
class PingTestCase(NoNetworkMixin, TestCase):
    def grant(self, *names, constraints=None, user=None):
        """Grant ``app.action_model`` permissions, optionally object-constrained."""
        for name in names:
            object_type, action = resolve_permission_type(name)
            perm = ObjectPermission(name=f"{name} {constraints}"[:100], actions=[action], constraints=constraints)
            perm.save()
            perm.users.add(user or self.user)
            perm.object_types.add(ObjectType.objects.get_for_model(object_type.model_class()))

    def fresh_user(self):
        return User.objects.get(pk=self.user.pk)


def make_ip(address, **kwargs):
    ip = IPAddress.objects.create(address=IPNetwork(address), **kwargs)
    ip.refresh_from_db()
    return ip


def make_prefix(prefix, **kwargs):
    obj = Prefix.objects.create(prefix=IPNetwork(prefix), **kwargs)
    obj.refresh_from_db()
    return obj


def make_vrf(name):
    return VRF.objects.create(name=name)


def make_result(ip, **kwargs):
    kwargs.setdefault("is_reachable", True)
    return PingResult.objects.create(ip_address=ip, **kwargs)


def make_history(ip, **kwargs):
    from django.utils import timezone

    kwargs.setdefault("is_reachable", True)
    kwargs.setdefault("checked_at", timezone.now())
    return PingHistory.objects.create(ip_address=ip, **kwargs)


def make_settings(**kwargs):
    settings = PluginSettings.load()
    if kwargs:
        # queryset update: no post_save rescheduling
        PluginSettings.objects.filter(pk=settings.pk).update(**kwargs)
    return PluginSettings.load()


def jobs_named(prefix_name):
    return Job.objects.filter(name__startswith=prefix_name)
