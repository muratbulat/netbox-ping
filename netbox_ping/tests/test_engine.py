"""DB-backed engine tests: stale removal, errors, VRFs, discovery, IPv6, scheduling, transport."""

import ipaddress
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from core.models import Job, ObjectChange
from dcim.models import Interface
from extras.models import Tag
from ipam.models import IPAddress, Prefix
from utilities.testing.utils import create_test_device, create_test_virtualmachine

from netbox_ping import jobs, utils
from netbox_ping.models import (
    DnsHistory,
    PingHistory,
    PingResult,
    PrefixSchedule,
    ScanEvent,
    SSHJumpHost,
    SubnetScanResult,
)

from .base import (
    DOWN,
    ERROR,
    UP,
    PingTestCase,
    make_history,
    make_ip,
    make_prefix,
    make_result,
    make_settings,
    make_vrf,
)


def stale_settings(**kwargs):
    values = {
        "stale_enabled": True,
        "stale_scans_threshold": 1,
        "stale_remove_enabled": True,
        "stale_remove_days": 1,
        "perform_dns_lookup": False,
    }
    values.update(kwargs)
    return make_settings(**values)


class StaleRemovalTest(PingTestCase):
    def setUp(self):
        super().setUp()
        self.prefix = make_prefix("192.0.2.0/24")

    def scan(self, settings=None, **kwargs):
        settings = settings or stale_settings()
        utils.scan_prefix(self.prefix, perform_dns=False, dns_settings=settings, **kwargs)
        # Never-seen IPs age from record creation and are not removed in the run that tags them
        PingResult.objects.update(created=timezone.now() - timedelta(days=30))
        return utils.scan_prefix(self.prefix, perform_dns=False, dns_settings=settings, **kwargs)

    def assertSurvives(self, ip):
        result = self.scan()
        self.assertTrue(IPAddress.objects.filter(pk=ip.pk).exists(), f"{ip} was deleted")
        self.assertEqual(result["removed"], 0)

    def test_eligible_removed(self):
        ip = make_ip("192.0.2.10/24")
        result = self.scan()
        self.assertEqual(result["removed"], 1)
        self.assertFalse(IPAddress.objects.filter(pk=ip.pk).exists())
        event = ScanEvent.objects.get(event_type="ip_removed_stale")
        self.assertIsNone(event.ip_address)
        self.assertEqual(event.detail["ip_address"], "192.0.2.10/24")

    def test_never_seen_recent_ip_keeps(self):
        ip = make_ip("192.0.2.10/24")
        for _ in range(3):
            result = utils.scan_prefix(self.prefix, perform_dns=False, dns_settings=stale_settings())
        self.assertEqual(result["removed"], 0)
        self.assertTrue(IPAddress.objects.filter(pk=ip.pk).exists())

    def test_excluded_child_prefix_keeps_on_parent_scan(self):
        child = make_prefix("192.0.2.0/28")
        PrefixSchedule.objects.create(prefix=child, stale_mode="exclude")
        self.assertSurvives(make_ip("192.0.2.10/24"))

    def test_removal_is_change_logged(self):
        ip = make_ip("192.0.2.10/24")
        pk = ip.pk
        self.scan()
        change = ObjectChange.objects.get(changed_object_id=pk, action="delete")
        self.assertEqual(change.user_name, "netbox-ping")

    def test_disabled_keeps(self):
        ip = make_ip("192.0.2.10/24")
        self.assertEqual(self.scan(stale_settings(stale_remove_enabled=False))["removed"], 0)
        self.assertTrue(PingResult.objects.get(ip_address=ip).is_stale)

    def test_recently_seen_keeps(self):
        ip = make_ip("192.0.2.10/24")
        make_result(ip, last_seen=timezone.now())
        self.assertSurvives(ip)

    def test_excluded_prefix_keeps(self):
        PrefixSchedule.objects.create(prefix=self.prefix, stale_mode="exclude")
        self.assertSurvives(make_ip("192.0.2.10/24"))

    def test_reserved(self):
        self.assertSurvives(make_ip("192.0.2.10/24", status="reserved"))

    def test_role(self):
        self.assertSurvives(make_ip("192.0.2.10/24", role="vip"))

    def test_assigned(self):
        device = create_test_device("dev1")
        iface = Interface.objects.create(device=device, name="eth0", type="1000base-t")
        self.assertSurvives(make_ip("192.0.2.10/24", assigned_object=iface))

    def test_primary_and_oob(self):
        from dcim.models import Device
        from virtualization.models import VirtualMachine

        device = create_test_device("dev1")
        vm = create_test_virtualmachine("vm1")
        primary = make_ip("192.0.2.10/24")
        oob = make_ip("192.0.2.11/24")
        vm_primary = make_ip("192.0.2.12/24")
        # set directly: the guard must not rely on the IP also being assigned
        Device.objects.filter(pk=device.pk).update(primary_ip4=primary, oob_ip=oob)
        VirtualMachine.objects.filter(pk=vm.pk).update(primary_ip4=vm_primary)
        self.assertEqual(self.scan()["removed"], 0)
        self.assertEqual(IPAddress.objects.count(), 3)

    def test_nat_outside_ip_with_nat_inside_set(self):
        inside = make_ip("198.51.100.1/24")
        self.assertSurvives(make_ip("192.0.2.10/24", nat_inside=inside))

    def test_nat_inside_ip_referenced_by_outside_ip(self):
        inside = make_ip("192.0.2.10/24")
        make_ip("198.51.100.1/24", nat_inside=inside)
        self.assertSurvives(inside)

    def test_protected_tags(self):
        for i, slug in enumerate(utils.PROTECTED_TAG_SLUGS):
            make_ip(f"192.0.2.{10 + i}/24").tags.add(Tag.objects.create(name=slug, slug=slug))
        self.assertEqual(self.scan()["removed"], 0)
        self.assertEqual(IPAddress.objects.count(), len(utils.PROTECTED_TAG_SLUGS))

    def test_errors_block_all_removal(self):
        make_ip("192.0.2.10/24")
        make_ip("192.0.2.11/24")
        self.ping.outcomes["192.0.2.11"] = ERROR
        result = self.scan()
        self.assertEqual((result["removed"], result["errors"]), (0, 1))
        self.assertEqual(IPAddress.objects.count(), 2)
        self.assertTrue(result["removal_skipped_reason"])

    def test_fallback_blocks_removal_and_is_unconfirmed(self):
        ip = make_ip("192.0.2.10/24")
        make_result(ip, is_stale=True, is_reachable=False, consecutive_down_count=5)
        self.ping.default = DOWN
        jumphost = SSHJumpHost.objects.create(name="jh", host="192.0.2.250", username="u", key_file="/nonexistent")
        result = self.scan(jumphost=jumphost, fallback_to_local=True)
        self.assertTrue(result["fallback_used"])
        self.assertEqual((result["removed"], result["down"], result["errors"]), (0, 0, 1))
        self.assertEqual(PingResult.objects.get().consecutive_down_count, 5)
        self.assertFalse(PingHistory.objects.exists())

    def test_fallback_with_reply_blocks_removal(self):
        make_ip("192.0.2.10/24")
        up = make_ip("192.0.2.11/24")
        self.ping.outcomes[str(up.address.ip)] = UP
        jumphost = SSHJumpHost.objects.create(name="jh", host="192.0.2.250", username="u", key_file="/nonexistent")
        result = self.scan(jumphost=jumphost, fallback_to_local=True)
        self.assertEqual(result["removed"], 0)
        self.assertEqual(IPAddress.objects.count(), 2)

    def test_manual_scan_and_manual_job(self):
        ip = make_ip("192.0.2.10/24")
        self.assertEqual(self.scan(stale_check=False)["removed"], 0)
        job = jobs.PrefixScanJob.enqueue(data={"prefix_id": self.prefix.pk, "manual": True}, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, "completed", job.error)
        self.assertTrue(IPAddress.objects.filter(pk=ip.pk).exists())

    def test_scheduled_job_removes(self):
        ip = make_ip("192.0.2.10/24")
        stale_settings(auto_scan_enabled=True)
        make_result(ip, is_reachable=False, is_stale=True, consecutive_down_count=5)
        PingResult.objects.update(created=timezone.now() - timedelta(days=30))
        job = jobs.PrefixScanJob.enqueue(data={"prefix_id": self.prefix.pk}, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, "completed", job.error)
        self.assertFalse(IPAddress.objects.filter(pk=ip.pk).exists())


class ExecutionErrorTest(PingTestCase):
    def test_errors_change_nothing(self):
        prefix = make_prefix("192.0.2.0/24")
        ip = make_ip("192.0.2.10/24", dns_name="keep.example.com")
        checked = timezone.now() - timedelta(hours=1)
        make_result(ip, consecutive_down_count=2, is_reachable=True, dns_name="keep.example.com", last_checked=checked)
        settings = make_settings(
            dns_sync_to_netbox=True,
            dns_clear_on_missing=True,
            dns_preserve_if_alive=False,
            stale_enabled=True,
            stale_scans_threshold=1,
        )
        for outcome in utils.OPERATIONAL_FAILURES:
            with self.subTest(outcome=outcome):
                self.ping.default = outcome
                scan = utils.scan_prefix(prefix, perform_dns=True, dns_settings=settings)
                single = utils.execute_single_ping(ip, settings)
                self.assertEqual(scan["errors"], 1)
                self.assertFalse(single["is_reachable"])
                result = PingResult.objects.get()
                self.assertEqual(
                    (
                        result.consecutive_down_count,
                        result.is_reachable,
                        result.is_stale,
                        result.dns_name,
                        result.last_checked,
                    ),
                    (2, True, False, "keep.example.com", checked),
                )
                ip.refresh_from_db()
                self.assertEqual(ip.dns_name, "keep.example.com")
                self.assertFalse(PingHistory.objects.exists())
                self.assertFalse(DnsHistory.objects.exists())
                self.assertFalse(ScanEvent.objects.exists())


class VRFAndDiscoveryTest(PingTestCase):
    def setUp(self):
        super().setUp()
        self.vrf_a, self.vrf_b = make_vrf("a"), make_vrf("b")
        self.prefix_a = make_prefix("192.0.2.0/29", vrf=self.vrf_a)
        self.prefix_b = make_prefix("192.0.2.0/29", vrf=self.vrf_b)
        self.prefix_global = make_prefix("192.0.2.0/29")
        self.settings = make_settings(perform_dns_lookup=False)

    def test_scan_isolated(self):
        a = make_ip("192.0.2.1/29", vrf=self.vrf_a)
        b = make_ip("192.0.2.1/29", vrf=self.vrf_b)
        g = make_ip("192.0.2.2/29")
        utils.scan_prefix(self.prefix_a, perform_dns=False, dns_settings=self.settings)
        self.assertEqual(list(PingResult.objects.values_list("ip_address", flat=True)), [a.pk])
        utils.scan_prefix(self.prefix_global, perform_dns=False, dns_settings=self.settings)
        self.assertEqual(set(PingResult.objects.values_list("ip_address", flat=True)), {a.pk, g.pk})
        self.assertFalse(PingResult.objects.filter(ip_address=b).exists())

    def test_discover_isolated_and_idempotent(self):
        make_ip("192.0.2.1/29")  # global
        make_ip("192.0.2.2/29", vrf=self.vrf_b)
        self.ping.outcomes = {"192.0.2.1": UP, "192.0.2.2": UP}
        first = utils.discover_prefix(self.prefix_a, perform_dns=False, dns_settings=self.settings)
        self.assertEqual(sorted(first["discovered"]), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(first["total_scanned"], 6)
        self.assertEqual(IPAddress.objects.filter(vrf=self.vrf_a).count(), 2)
        second = utils.discover_prefix(self.prefix_a, perform_dns=False, dns_settings=self.settings)
        self.assertEqual(second["discovered"], [])
        self.assertEqual(IPAddress.objects.count(), 4)
        self.assertEqual(PingResult.objects.count(), 2)

    def test_discover_existing_with_other_mask_not_duplicated(self):
        make_ip("192.0.2.1/32", vrf=self.vrf_a)
        self.ping.outcomes = {"192.0.2.1": UP}
        result = utils.discover_prefix(self.prefix_a, perform_dns=False, dns_settings=self.settings)
        self.assertEqual(result["discovered"], [])
        self.assertEqual(IPAddress.objects.count(), 1)

    def test_discover_without_vrf_inheritance(self):
        self.ping.outcomes = {"192.0.2.1": UP}
        settings = make_settings(discover_inherit_vrf_from_prefix=False)
        utils.discover_prefix(self.prefix_a, perform_dns=False, dns_settings=settings)
        self.assertIsNone(IPAddress.objects.get().vrf)


class IPv6Test(PingTestCase):
    def test_oversized_discovery_rejected_without_enumeration(self):
        prefix = make_prefix("2001:db8::/64")
        with patch("netbox_ping.utils.iter_discovery_hosts", side_effect=AssertionError("enumerated")):
            with self.assertRaises(utils.DiscoveryTargetLimitError):
                utils.discover_prefix(prefix, perform_dns=False, dns_settings=make_settings())
            job = jobs.PrefixDiscoverJob.enqueue(data={"prefix_id": prefix.pk, "manual": True}, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, "failed")
        self.assertIn("limit", job.error)
        self.assertEqual(self.ping.calls, [])

    def test_scan_large_prefix_pings_registered_only(self):
        prefix = make_prefix("2001:db8::/32")
        make_ip("2001:db8::1/64")
        make_ip("2001:db8:1::1/64")
        self.ping.default = UP
        result = utils.scan_prefix(prefix, perform_dns=False, dns_settings=make_settings())
        self.assertEqual(sorted(self.ping.calls), ["2001:db8:1::1", "2001:db8::1"])
        self.assertEqual(result["up"], 2)
        self.assertEqual(SubnetScanResult.objects.get().total_hosts, utils.DB_INT_MAX)

    def test_small_ipv6_discovery(self):
        prefix = make_prefix("2001:db8::/126")
        self.ping.default = UP
        result = utils.discover_prefix(prefix, perform_dns=False, dns_settings=make_settings())
        self.assertEqual(len(result["discovered"]), 3)
        for value in result["discovered"]:
            self.assertIn(ipaddress.ip_address(value), ipaddress.ip_network("2001:db8::/126"))


class SchedulingTest(PingTestCase):
    def test_schedule_next_scan(self):
        prefix = make_prefix("192.0.2.0/24")
        settings = make_settings(auto_scan_enabled=True, auto_scan_interval=60)
        jobs._schedule_next_scan(prefix, settings)
        first = SubnetScanResult.objects.get()
        self.assertEqual(Job.objects.get().pk, first.scan_job_id)
        self.assertEqual(Job.objects.get().status, "scheduled")
        self.assertGreater(first.next_scan_at, timezone.now() + timedelta(minutes=59))
        jobs._schedule_next_scan(prefix, settings)
        self.assertEqual(Job.objects.count(), 1)
        jobs._schedule_next_scan(prefix, make_settings(auto_scan_enabled=False))
        result = SubnetScanResult.objects.get()
        self.assertEqual((result.next_scan_at, result.scan_job_id), (None, None))
        self.assertFalse(Job.objects.exists())

    def test_schedule_next_discover(self):
        settings = make_settings(auto_discover_enabled=True, auto_discover_interval=60)
        ok, huge = make_prefix("192.0.2.0/24"), make_prefix("2001:db8::/64")
        jobs._schedule_next_discover(ok, settings)
        jobs._schedule_next_discover(ok, settings)
        jobs._schedule_next_discover(huge, settings)
        self.assertEqual(Job.objects.count(), 1)
        self.assertIsNotNone(SubnetScanResult.objects.get(prefix=ok).next_discover_at)
        self.assertFalse(SubnetScanResult.objects.filter(prefix=huge).exists())

    def test_superseded_scheduled_job_does_nothing(self):
        prefix = make_prefix("192.0.2.0/24")
        make_ip("192.0.2.1/24")
        SubnetScanResult.objects.create(prefix=prefix, scan_job_id=999999, discover_job_id=999999)
        for cls in (jobs.PrefixScanJob, jobs.PrefixDiscoverJob):
            cls.enqueue(data={"prefix_id": prefix.pk}, immediate=True)
        self.assertEqual(self.ping.calls, [])

    def test_auto_schedule_filter(self):
        included = ["192.0.2.0/26", "192.0.2.0/28", "2001:db8::/32", "2001:db8:1::/64", "2001:db8::/126"]
        excluded = ["198.51.100.0/24", "203.0.113.0/25"]
        for value in included + excluded:
            make_prefix(value)
        found = Prefix.objects.filter(utils.auto_schedule_filter(make_settings(max_prefix_size=26)))
        self.assertEqual(sorted(str(p.prefix) for p in found), sorted(included))

    def test_schedule_recovery_job(self):
        v4 = make_prefix("192.0.2.0/28")
        v6 = make_prefix("2001:db8::/64")
        big = make_prefix("198.51.100.0/24")
        make_settings(auto_scan_enabled=True, auto_discover_enabled=True, max_prefix_size=26)
        for _ in range(2):
            job = jobs.ScheduleRecoveryJob.enqueue(immediate=True)
            job.refresh_from_db()
            self.assertEqual(job.status, "completed", job.error)
        results = {r.prefix_id: r for r in SubnetScanResult.objects.all()}
        self.assertNotIn(big.pk, results)
        self.assertTrue(results[v4.pk].scan_job_id and results[v4.pk].discover_job_id)
        self.assertTrue(results[v6.pk].scan_job_id)
        self.assertIsNone(results[v6.pk].discover_job_id)
        self.assertEqual(Job.objects.filter(status="scheduled").count(), 3)


class JumphostResolutionTest(PingTestCase):
    def test_matrix(self):
        prefix = make_prefix("192.0.2.0/24")
        jumphost = SSHJumpHost.objects.create(name="jh", host="192.0.2.250", username="u", key_file="/nonexistent")
        schedule = PrefixSchedule.objects.create(prefix=prefix)
        error = utils.SSHConfigurationError
        for mode in ("force_ssh", "force_local", "follow_global"):
            for enabled in (True, False):
                for present in (True, False):
                    for fallback in (True, False):
                        if mode == "force_local":
                            expected = (None, True)
                        elif mode == "force_ssh":
                            expected = (jumphost, False) if present else error
                        elif not enabled:
                            expected = (None, True)
                        elif present:
                            expected = (jumphost, fallback)
                        else:
                            expected = (None, True) if fallback else error
                        with self.subTest(mode=mode, enabled=enabled, present=present, fallback=fallback):
                            PrefixSchedule.objects.filter(pk=schedule.pk).update(ping_mode=mode)
                            settings = make_settings(
                                ssh_jumphost_enabled=enabled,
                                ssh_fallback_to_local=fallback,
                                default_jumphost=jumphost if present else None,
                            )
                            if expected is error:
                                with self.assertRaises(error):
                                    utils.resolve_jumphost(prefix, settings)
                            else:
                                self.assertEqual(utils.resolve_jumphost(prefix, settings), expected)

    def test_no_fallback_fails_job_without_pinging(self):
        prefix = make_prefix("192.0.2.0/24")
        ip = make_ip("192.0.2.1/24")
        jumphost = SSHJumpHost.objects.create(name="jh", host="192.0.2.250", username="u", key_file="/nonexistent")
        make_settings(ssh_jumphost_enabled=True, ssh_fallback_to_local=False, default_jumphost=jumphost)
        job = jobs.PrefixScanJob.enqueue(data={"prefix_id": prefix.pk, "manual": True}, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, "failed")
        self.assertEqual(self.ping.calls, [])
        self.assertFalse(PingResult.objects.filter(ip_address=ip).exists())

    def test_fallback_down_is_unconfirmed_single_ping(self):
        ip = make_ip("192.0.2.1/24")
        make_history(ip)
        make_result(ip)
        jumphost = SSHJumpHost.objects.create(name="jh", host="192.0.2.250", username="u", key_file="/nonexistent")
        settings = make_settings(ssh_jumphost_enabled=True, default_jumphost=jumphost)
        result = utils.execute_single_ping(ip, settings)
        self.assertTrue(result["fallback_used"])
        self.assertTrue(result["outcome"].is_failure)
        self.assertTrue(PingResult.objects.get().is_reachable)
        self.assertEqual(PingHistory.objects.count(), 1)
