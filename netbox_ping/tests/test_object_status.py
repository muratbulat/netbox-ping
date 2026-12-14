"""Ping Status column of the Device and Virtual Machine tables."""

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.html import escape

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Site
from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

from netbox_ping import object_status as status
from netbox_ping.models import PingResult

from .base import PingTestCase, make_ip, make_result, make_vrf

U, D, S, N = "up", "down", "skipped", "unchecked"


class Factory:
    def inventory(self):
        self.site = Site.objects.create(name="site1", slug="site1")
        manufacturer = Manufacturer.objects.create(name="maker", slug="maker")
        self.type = DeviceType.objects.create(manufacturer=manufacturer, model="model", slug="model")
        self.role = DeviceRole.objects.create(name="role", slug="role")
        cluster_type = ClusterType.objects.create(name="kind", slug="kind")
        self.cluster = Cluster.objects.create(name="cluster1", type=cluster_type)

    def device(self, name, **kwargs):
        return Device.objects.create(name=name, site=self.site, device_type=self.type, role=self.role, **kwargs)

    def vm(self, name, **kwargs):
        return VirtualMachine.objects.create(name=name, cluster=self.cluster, **kwargs)

    def interface(self, parent, name="eth0", enabled=True):
        if isinstance(parent, Device):
            return Interface.objects.create(device=parent, name=name, type="1000base-t", enabled=enabled)
        return VMInterface.objects.create(virtual_machine=parent, name=name, enabled=enabled)

    def address(self, address, interface=None, result=None, **kwargs):
        ip = make_ip(address, assigned_object=interface, **kwargs)
        if result == S:
            make_result(ip, is_reachable=False, is_skipped=True, last_checked=timezone.now())
        elif result in (U, D):
            make_result(ip, is_reachable=result == U, last_checked=timezone.now(), response_time_ms=1.5)
        return ip


class AggregateTest(PingTestCase):
    def test_states(self):
        cases = {
            (): status.NO_IP,
            (U,): status.UP,
            (U, U): status.UP,
            (U, N): status.UP,
            (U, S): status.UP,
            (U, D): status.PARTIAL,
            (U, D, N): status.PARTIAL,
            (D,): status.DOWN,
            (D, D): status.DOWN,
            (D, N): status.UNKNOWN,
            (D, S): status.UNKNOWN,
            (S,): status.UNKNOWN,
            (S, N): status.UNKNOWN,
            (N,): status.NOT_CHECKED,
            (N, N): status.NOT_CHECKED,
        }
        for observations, expected in cases.items():
            self.assertEqual(status.aggregate(observations), expected, observations)


class ResolutionTest(Factory, PingTestCase):
    def setUp(self):
        super().setUp()
        self.inventory()
        self.user.is_superuser = True
        self.user.save()

    def addresses(self, obj):
        parent = "device" if isinstance(obj, Device) else "virtual_machine"
        obj.refresh_from_db()
        found = status.load_addresses([obj], self.fresh_user(), parent)[obj.pk]
        return {a.address: a for a in found}

    def test_nothing_to_show(self):
        bare = self.device("bare")
        self.interface(self.device("no-ip"))
        self.assertEqual(self.addresses(bare), {})
        self.assertEqual(self.addresses(Device.objects.get(name="no-ip")), {})
        self.assertEqual(self.addresses(self.vm("vm-bare")), {})

    def test_every_enabled_interface_and_both_families_without_a_primary(self):
        for parent in (self.device("d1"), self.vm("v1")):
            net = 1 if isinstance(parent, Device) else 2
            eth0, eth1 = self.interface(parent), self.interface(parent, "eth1")
            self.address(f"192.0.2.{net}/32", eth0, U)
            self.address(f"198.51.100.{net}/32", eth0, D)
            self.address(f"2001:db8::{net}/128", eth1, S)
            found = self.addresses(parent)
            self.assertEqual(len(found), 3)
            self.assertEqual(found[f"2001:db8::{net}/128"].interface, "eth1")
            self.assertEqual(status.aggregate(a.observation for a in found.values()), status.PARTIAL)

    def test_primaries_are_marked_and_counted_once(self):
        device = self.device("d1")
        eth0 = self.interface(device)
        v4 = self.address("192.0.2.1/24", eth0, U)
        v6 = self.address("2001:db8::1/64", eth0, U)
        device.primary_ip4, device.primary_ip6 = v4, v6
        device.save()
        found = self.addresses(device)
        self.assertEqual(len(found), 2)
        self.assertTrue(all(a.primary for a in found.values()))

    def test_disabled_shared_and_out_of_band_addresses_are_excluded(self):
        device = self.device("d1")
        on, off = self.interface(device), self.interface(device, "eth1", enabled=False)
        self.address("192.0.2.1/32", off, D)
        self.address("192.0.2.2/32", on, D, role="vip")
        self.address("192.0.2.3/32", on, D, role="anycast")
        device.oob_ip = self.address("192.0.2.4/32", on, D)
        self.address("192.0.2.5/32", on, U, role="secondary")
        device.save()
        self.assertEqual(list(self.addresses(device)), ["192.0.2.5/32"])
        primary_on_disabled = self.address("192.0.2.6/32", off, U)
        Device.objects.filter(pk=device.pk).update(primary_ip4=primary_on_disabled)
        self.assertNotIn("192.0.2.6/32", self.addresses(device))

    def test_virtual_machine_never_inherits_from_its_host(self):
        host = self.device("host")
        self.address("192.0.2.1/24", self.interface(host), U)
        vm = self.vm("guest", device=host, status="offline")
        self.assertEqual(self.addresses(vm), {})
        self.address("192.0.2.2/24", self.interface(vm), U)
        self.assertEqual(list(self.addresses(vm)), ["192.0.2.2/24"])

    def test_duplicate_addresses_in_other_vrfs_stay_separate(self):
        one, two = self.device("d1"), self.device("d2")
        self.address("192.0.2.1/24", self.interface(one), U, vrf=make_vrf("red"))
        self.address("192.0.2.1/24", self.interface(two), D, vrf=make_vrf("blue"))
        self.assertEqual(self.addresses(one)["192.0.2.1/24"].observation, U)
        self.assertEqual(self.addresses(two)["192.0.2.1/24"].observation, D)

    def test_reassignment_and_deletion(self):
        one, two = self.device("d1"), self.device("d2")
        first, second = self.interface(one), self.interface(two)
        ip = self.address("192.0.2.1/24", first, U)
        ip.assigned_object = second
        ip.save()
        self.assertEqual(self.addresses(one), {})
        self.assertEqual(list(self.addresses(two)), ["192.0.2.1/24"])
        PingResult.objects.all().delete()
        self.assertEqual(self.addresses(two)["192.0.2.1/24"].observation, N)
        ip.delete()
        self.assertEqual(self.addresses(two), {})


class PermissionTest(Factory, PingTestCase):
    def setUp(self):
        super().setUp()
        self.inventory()
        self.dev = self.device("d1")
        eth0 = self.interface(self.dev, "uplink-eth0")
        self.address("192.0.2.1/32", eth0, U)
        self.hidden = self.address("192.0.2.2/32", eth0, D)

    def load(self):
        found = status.load_addresses([self.dev], self.fresh_user(), "device")[self.dev.pk]
        return {a.address: a for a in found}

    def test_restricted_addresses_do_not_affect_the_state(self):
        self.grant("ipam.view_ipaddress", constraints={"address": "192.0.2.1/32"})
        self.grant("netbox_ping.view_pingresult", "dcim.view_interface")
        found = self.load()
        self.assertEqual(list(found), ["192.0.2.1/32"])
        html = status.render_status(list(found.values()))
        self.assertIn("text-bg-success", html)
        self.assertNotIn("192.0.2.2", html)

    def test_restricted_results_count_as_not_checked(self):
        self.grant("ipam.view_ipaddress", "dcim.view_interface")
        self.grant("netbox_ping.view_pingresult", constraints={"is_reachable": True})
        self.assertEqual(self.load()["192.0.2.2/32"].observation, N)

    def test_interface_name_needs_permission(self):
        self.grant("ipam.view_ipaddress", "netbox_ping.view_pingresult")
        self.assertEqual({a.interface for a in self.load().values()}, {""})


class TableTest(Factory, PingTestCase):
    def setUp(self):
        super().setUp()
        self.inventory()
        self.user.is_superuser = True
        self.user.save()
        for n in range(1, 7):
            device, vm = self.device(f"d{n}"), self.vm(f"v{n}")
            self.address(f"192.0.2.{n}/32", self.interface(device), U)
            self.address(f"198.51.100.{n}/32", self.interface(vm), D)

    def enable(self):
        """What Configure Table stores (``include_columns`` does not exist before NetBox 4.6)."""
        config = self.fresh_user().config
        for table in ("DeviceTable", "VirtualMachineTable"):
            config.set(f"tables.{table}.columns", ["name", "ping_status"])
        config.save()

    def get(self, name, **params):
        response = self.client.get(reverse(name), params)
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_column_is_optional(self):
        for name in ("dcim:device_list", "virtualization:virtualmachine_list"):
            html = self.get(name)
            self.assertNotIn("Last known results", html)
            self.assertNotIn('data-bs-html="true"', html)

    def test_column_and_export(self):
        self.enable()
        for name, badge, ip in (
            ("dcim:device_list", "text-bg-success", "192.0.2."),
            ("virtualization:virtualmachine_list", "text-bg-danger", "198.51.100."),
        ):
            html = self.get(name)
            self.assertEqual(html.count("Last known results"), 6, name)
            self.assertIn(badge, html)
            self.assertIn(ip, html)

    def test_queries_do_not_grow_with_rows(self):
        self.enable()
        for name, one in (("dcim:device_list", "d1"), ("virtualization:virtualmachine_list", "v1")):
            self.get(name)  # first use stores preferences
            counts = []
            for params, rows in (({"q": one}, 1), ({}, 6)):
                with CaptureQueriesContext(connection) as queries:
                    self.assertEqual(self.get(name, **params).count("Last known results"), rows)
                counts.append(len(queries))
            self.assertEqual(*counts, name)

    def test_tooltip_markup_stays_inside_its_attribute(self):
        self.enable()
        Interface.objects.filter(device__name="d1").update(name='"><script>alert(1)</script>')
        html = self.get("dcim:device_list")
        self.assertNotIn("<script>alert(1)", html)
        self.assertNotIn('<div class="text-start">', html)
        self.assertIn(escape('<div class="text-start">'), html)

    def test_export_contains_the_state(self):
        self.enable()
        for name, label in (("dcim:device_list", "Up"), ("virtualization:virtualmachine_list", "Down")):
            response = self.client.get(reverse(name), {"export": "table"})
            content = b"".join(response) if response.streaming else response.content
            self.assertIn("Ping Status", content.decode())
            self.assertIn(f",{label}", content.decode())

    def names(self, url, **params):
        response = self.client.get(reverse(url), params)
        self.assertEqual(response.status_code, 200)
        return [row.record.name for row in response.context["table"].paginated_rows]

    def test_sorting_covers_the_whole_queryset(self):
        self.enable()
        # one of each: partial, down, not checked, no IP next to the six that are up (devices)
        self.address("203.0.113.1/32", Interface.objects.get(device__name="d6"), D)
        down = self.device("d7")
        self.address("203.0.113.2/32", self.interface(down), D)
        self.address("203.0.113.3/32", self.interface(self.device("d8")))
        self.device("d9")
        ascending = ["d7", "d6", "d8", "d1", "d2", "d3", "d4", "d5", "d9"]
        self.assertEqual(self.names("dcim:device_list", sort="ping_status"), ascending)
        self.assertEqual(
            self.names("dcim:device_list", sort="-ping_status"), ["d9", "d1", "d2", "d3", "d4", "d5", "d8", "d6", "d7"]
        )
        self.assertIn("sort=", self.get("dcim:device_list"))

    def test_sorting_pages_through_the_sorted_list(self):
        self.enable()
        for n in range(7, 61):
            self.device(f"d{n:02}")  # no IP: sorts last
        self.address("203.0.113.9/32", self.interface(Device.objects.get(name="d60")), D)
        first = self.names("dcim:device_list", sort="ping_status", per_page=25)
        self.assertEqual(first[:2], ["d60", "d1"])
        self.assertEqual(len(first), 25)

    def test_sorting_virtual_machines(self):
        self.enable()
        self.vm("v0")
        self.assertEqual(self.names("virtualization:virtualmachine_list", sort="ping_status")[-1], "v0")

    def test_sorting_ignores_what_the_user_may_not_see(self):
        self.address("203.0.113.1/32", Interface.objects.get(device__name="d6"), D)
        self.user.is_superuser = False
        self.user.save()
        self.grant("dcim.view_device", "netbox_ping.view_pingresult")
        self.grant("ipam.view_ipaddress", constraints={"address__net_contained": "192.0.2.0/24"})
        self.enable()
        # d6's down address is hidden, so it is not sorted to the front
        self.assertEqual(self.names("dcim:device_list", sort="ping_status"), ["d1", "d2", "d3", "d4", "d5", "d6"])

    def test_saved_order_does_no_work_without_the_column(self):
        self.enable()
        self.get("dcim:device_list", sort="ping_status")
        config = self.fresh_user().config
        config.set("tables.DeviceTable.columns", ["name"])
        config.save()
        with CaptureQueriesContext(connection) as queries:
            self.get("dcim:device_list")
        self.assertFalse([q for q in queries if "netbox_ping_pingresult" in q["sql"]])

    def test_without_permission_nothing_is_shown(self):
        self.user.is_superuser = False
        self.user.save()
        self.grant("dcim.view_device")
        self.enable()
        html = self.get("dcim:device_list")
        self.assertNotIn("Last known results", html)
        self.assertNotIn("192.0.2.1", html)
