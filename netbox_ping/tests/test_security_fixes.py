"""Regression tests for the findings of the independent security review."""

from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from core.models import Job, ObjectChange
from ipam.models import IPAddress
from netbox.context import current_request

from netbox_ping import jobs, utils
from netbox_ping.forms import PluginSettingsForm, PrefixScheduleForm, SSHJumpHostForm
from netbox_ping.models import SSHJumpHost, PingHistory, PingResult, PrefixSchedule, ScanEvent, SubnetScanResult
from netbox_ping.reports import IncidentReport
from netbox_ping.ssh import SSHConfigurationError, _check_key_directory

from netbox_ping.views import _visible_result_count

from .base import make_history, UP, PingTestCase, make_ip, make_prefix, make_result, make_settings


class DnsSyncPermissionTest(PingTestCase):
    def _scan(self, user):
        prefix = make_prefix("192.0.2.0/24")
        ip = make_ip("192.0.2.10/24", dns_name="old.example.com")
        settings = make_settings(dns_sync_to_netbox=True, perform_dns_lookup=True)
        found = utils.DnsResult(utils.DnsStatus.FOUND, "new.example.com", "")
        self.ping.default = UP
        from unittest.mock import patch

        with patch("netbox_ping.utils.resolve_dns_detailed", return_value=found):
            utils.scan_prefix(prefix, perform_dns=True, dns_settings=settings, user=user)
        ip.refresh_from_db()
        return ip

    def test_user_without_change_permission_cannot_rewrite_dns(self):
        self.assertEqual(self._scan(self.user).dns_name, "old.example.com")

    def test_system_job_syncs_and_change_logs(self):
        ip = self._scan(None)
        self.assertEqual(ip.dns_name, "new.example.com")
        self.assertTrue(ObjectChange.objects.filter(changed_object_id=ip.pk, action="update").exists())


class ConstrainedPermissionTest(PingTestCase):
    def test_constrained_grant_is_not_unconstrained(self):
        self.grant("ipam.delete_ipaddress", constraints={"pk": 0})
        self.assertFalse(utils.has_unconstrained_perm(self.fresh_user(), "ipam.delete_ipaddress"))
        self.grant("ipam.delete_ipaddress")
        self.assertTrue(utils.has_unconstrained_perm(self.fresh_user(), "ipam.delete_ipaddress"))

    def test_schedule_cannot_enable_discovery_without_ipam_add(self):
        schedule = PrefixSchedule(prefix=make_prefix("192.0.2.0/24"))
        data = {
            "scan_mode": "follow_global",
            "scan_interval": 60,
            "discover_mode": "custom_on",
            "discover_interval": 1440,
            "stale_mode": "follow_global",
            "ping_mode": "follow_global",
        }
        form = PrefixScheduleForm(data, instance=schedule, user=self.user)
        self.assertFalse(form.is_valid())
        self.assertIn("discover_mode", form.errors)

    def test_digest_recipients_need_unrestricted_ip_view(self):
        form = PluginSettingsForm({"email_recipients": "a@example.com"}, instance=make_settings(), user=self.user)
        form.is_valid()
        self.assertIn("email_recipients", form.errors)

    def test_discovery_respects_add_constraints(self):
        prefix = make_prefix("192.0.2.0/30")
        self.grant("ipam.add_ipaddress", constraints={"address__net_host": "192.0.2.1"})
        self.ping.default = UP
        utils.discover_prefix(prefix, perform_dns=False, user=self.fresh_user())
        self.assertEqual([str(ip.address.ip) for ip in IPAddress.objects.all()], ["192.0.2.1"])


class KeyDirectoryTest(PingTestCase):
    @override_settings(PLUGINS_CONFIG={"netbox_ping": {"ssh_key_directory": "/etc/netbox/ssh"}})
    def test_key_outside_directory_rejected(self):
        _check_key_directory("/etc/netbox/ssh/id")
        for path in ("/root/.ssh/id", "/etc/netbox/ssh/../secret"):
            with self.assertRaises(SSHConfigurationError):
                _check_key_directory(path)


class SecondReviewTest(PingTestCase):
    def test_bulk_delete_all_spares_rows_for_invisible_ips(self):
        visible, hidden = make_ip("192.0.2.1/24"), make_ip("192.0.2.2/24")
        make_result(visible)
        make_result(hidden)
        self.grant("netbox_ping.view_pingresult", "netbox_ping.delete_pingresult")
        self.grant("ipam.view_ipaddress", constraints={"pk": visible.pk})
        self.client.post(
            reverse("plugins:netbox_ping:pingresult_bulk_delete"),
            {"pk": list(PingResult.objects.values_list("pk", flat=True)), "_confirm": "1", "confirm": "on"},
        )
        self.assertEqual(list(PingResult.objects.values_list("ip_address_id", flat=True)), [hidden.pk])

    def test_schedule_cannot_enable_scans_that_would_delete(self):
        make_settings(stale_enabled=True, stale_remove_enabled=True)
        schedule = PrefixSchedule(prefix=make_prefix("192.0.2.0/24"))
        self.grant("netbox_ping.add_pinghistory")
        data = {
            "scan_mode": "custom_on",
            "scan_interval": 60,
            "discover_mode": "custom_off",
            "discover_interval": 1440,
            "stale_mode": "follow_global",
            "ping_mode": "follow_global",
        }
        form = PrefixScheduleForm(data, instance=schedule, user=self.fresh_user())
        self.assertFalse(form.is_valid())
        self.assertIn("scan_mode", form.errors)

    def test_global_switches_need_ipam_permissions(self):
        form = PluginSettingsForm(
            {"auto_discover_enabled": "on", "dns_sync_to_netbox": "on"},
            instance=make_settings(),
            user=self.user,
        )
        form.is_valid()
        self.assertIn("auto_discover_enabled", form.errors)
        self.assertIn("dns_sync_to_netbox", form.errors)

    def test_queued_job_uses_current_permissions(self):
        ip = make_ip("192.0.2.1/24")
        self.user.is_active = False
        self.user.save()
        job = jobs.SingleIPPingJob.enqueue(data={"ip_address_id": ip.pk}, user=self.user, immediate=True)
        job.refresh_from_db()
        self.assertNotEqual(job.status, "completed")
        self.assertEqual(self.ping.calls, [])


class RemainingFindingsTest(PingTestCase):
    def test_tab_badge_counts_only_visible(self):
        prefix = make_prefix("192.0.2.0/24")
        visible, hidden = make_ip("192.0.2.1/24"), make_ip("192.0.2.2/24")
        make_result(visible)
        make_result(hidden)
        self.grant("netbox_ping.view_pingresult")
        self.grant("ipam.view_ipaddress", constraints={"pk": visible.pk})
        token = current_request.set(SimpleNamespace(user=self.fresh_user()))
        try:
            self.assertEqual(_visible_result_count(prefix), 1)
        finally:
            current_request.reset(token)

    def test_removal_events_need_unrestricted_ip_view(self):
        ScanEvent.objects.create(event_type="ip_removed_stale", detail={"ip_address": "192.0.2.9/24"})
        self.grant("ipam.view_ipaddress", constraints={"pk": 0})
        self.assertEqual(IncidentReport().get_queryset({}, user=self.fresh_user()).count(), 0)
        self.grant("ipam.view_ipaddress")
        self.assertEqual(IncidentReport().get_queryset({}, user=self.fresh_user()).count(), 1)

    def test_settings_save_queues_one_job_instead_of_scheduling(self):
        make_prefix("192.0.2.0/24")
        settings = make_settings(auto_scan_enabled=True)
        with self.captureOnCommitCallbacks(execute=True):
            settings.save()
            settings.save()
        names = list(Job.objects.values_list("name", flat=True))
        self.assertEqual(names.count("Reschedule Ping Jobs"), 1)
        self.assertNotIn("Prefix Scan: 192.0.2.0/24", names)

    def test_reschedule_job_schedules_and_disabled_creates_no_rows(self):
        make_prefix("192.0.2.0/24")
        make_settings()
        jobs.RescheduleJob.enqueue(immediate=True)
        self.assertFalse(SubnetScanResult.objects.exists())
        make_settings(auto_scan_enabled=True)
        jobs.RescheduleJob.enqueue(immediate=True)
        self.assertTrue(SubnetScanResult.objects.get().scan_job_id)

    def test_only_superuser_sets_key_paths_without_directory(self):
        data = {"name": "j", "host": "jump.example.com", "port": 22, "username": "ping", "key_file": "/etc/netbox/k"}
        self.assertIn("key_file", SSHJumpHostForm(data, user=self.user).errors)
        self.user.is_superuser = True
        self.assertNotIn("key_file", SSHJumpHostForm(data, user=self.user).errors)


class FinalReviewTest(PingTestCase):
    def test_automatic_runs_stop_once_disabled(self):
        prefix = make_prefix("192.0.2.0/29")
        make_ip("192.0.2.1/29")
        make_settings()
        for cls in (jobs.PrefixScanJob, jobs.PrefixDiscoverJob):
            cls.enqueue(data={"prefix_id": prefix.pk}, immediate=True)
        self.assertEqual(self.ping.calls, [])
        self.assertEqual(IPAddress.objects.count(), 1)

    def test_reschedule_cancels_jobs_of_prefixes_leaving_the_filter(self):
        prefix = make_prefix("192.0.2.0/24")
        jobs._schedule_next_scan(prefix, make_settings(auto_scan_enabled=True))
        make_settings(auto_scan_enabled=True, max_prefix_size=28)
        jobs.RescheduleJob.enqueue(immediate=True)
        self.assertIsNone(SubnetScanResult.objects.get().scan_job_id)

    def test_probe_settings_need_delete_permission_while_auto_remove_is_on(self):
        settings = make_settings(stale_enabled=True, stale_remove_enabled=True, ping_count=3)
        form = PluginSettingsForm({"ping_count": 1}, instance=settings, user=self.user)
        form.is_valid()
        self.assertTrue(any("ipam.delete_ipaddress" in e for e in form.non_field_errors()))

    def test_dead_running_job_does_not_count_as_active(self):
        job = Job.objects.create(
            name="x",
            status="running",
            started=timezone.now() - timedelta(hours=2),
            job_id=uuid4(),
        )
        self.assertFalse(jobs._job_is_active(job.pk, ["running"]))
        Job.objects.filter(pk=job.pk).update(started=timezone.now())
        self.assertTrue(jobs._job_is_active(job.pk, ["running"]))


class HousekeepingTest(PingTestCase):
    def test_retention_can_be_switched_off(self):
        make_settings()
        event = ScanEvent.objects.create(event_type="ip_went_down")
        ScanEvent.objects.filter(pk=event.pk).update(created_at=timezone.now() - timedelta(days=30))
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": False}}):
            jobs.ScheduleRecoveryJob.enqueue(immediate=True)
        self.assertEqual(ScanEvent.objects.count(), 1)
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": True}}):
            jobs.ScheduleRecoveryJob.enqueue(immediate=True)
        self.assertEqual(ScanEvent.objects.count(), 0)


class RetentionTest(PingTestCase):
    """A worker start with all automation off deleted history above the cap and events older than 7 days."""

    def seed(self, **settings):
        make_settings(ping_history_max_records=2, new_ip_days_threshold=7, **settings)
        ip = make_ip("192.0.2.1/24")
        old = timezone.now() - timedelta(days=30)
        make_result(ip, is_new=True, discovered_at=old)
        for i in range(5):
            make_history(ip, checked_at=old + timedelta(minutes=i))
        for sent in (True, False):
            event = ScanEvent.objects.create(event_type="ip_went_down", digest_sent=sent)
            ScanEvent.objects.filter(pk=event.pk).update(created_at=old)

    def counts(self):
        return PingHistory.objects.count(), ScanEvent.objects.count(), PingResult.objects.filter(is_new=True).count()

    def test_recovery_run_keeps_everything_unless_retention_is_true(self):
        self.seed()
        for value in (False, "False", None):
            with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": value}}):
                jobs.ScheduleRecoveryJob.enqueue(immediate=True)
            self.assertEqual(self.counts(), (5, 2, 1), value)

    def test_worker_start_enqueue_path_keeps_everything(self):
        self.seed()
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": False}}):
            job = jobs.ScheduleRecoveryJob.enqueue_once(interval=1440)
            jobs.ScheduleRecoveryJob.handle(job)
        self.assertEqual(self.counts(), (5, 2, 1))

    def test_recovery_run_applies_retention_when_explicitly_enabled(self):
        self.seed()
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": True}}):
            jobs.ScheduleRecoveryJob.enqueue(immediate=True)
        self.assertEqual(self.counts(), (2, 0, 0))

    def test_digest_respects_retention_switch(self):
        self.seed(
            email_notifications_enabled=True,
            email_recipients="noc@example.com",
            email_digest_since=timezone.now() - timedelta(days=60),
        )
        for value, events in ((False, 2), (True, 0)):
            ScanEvent.objects.update(digest_sent=False)
            with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": value}}):
                jobs.EmailDigestJob.enqueue(immediate=True)
            self.assertEqual(ScanEvent.objects.count(), events, value)


class JumphostProbeGateTest(PingTestCase):
    def errors(self, **settings):
        jumphost = SSHJumpHost.objects.create(name="j", host="jump.example.com", username="ping", key_file="/k")
        make_settings(default_jumphost=jumphost, **settings)
        data = {"name": "j", "host": "other.example.com", "port": 22, "username": "ping", "key_file": "/k"}
        form = SSHJumpHostForm(data, instance=jumphost, user=self.user)
        form.is_valid()
        return form.non_field_errors()

    def test_redirecting_a_used_jumphost_needs_delete_permission_while_auto_remove_is_on(self):
        self.assertTrue(self.errors(stale_enabled=True, stale_remove_enabled=True))

    def test_not_gated_while_auto_remove_is_off(self):
        self.assertFalse(self.errors())


class ScheduledJobCleanupTest(PingTestCase):
    """A stored job ID that no longer refers to a plugin job must not remove somebody else's job."""

    def test_only_the_plugins_own_job_is_cancelled(self):
        prefix = make_prefix("192.0.2.0/24")
        for kind, schedule in (("scan", jobs._schedule_next_scan), ("discover", jobs._schedule_next_discover)):
            for enabled in (True, False):
                other = Job.objects.create(name="Unrelated report", status="scheduled", job_id=uuid4())
                SubnetScanResult.objects.update_or_create(prefix=prefix, defaults={f"{kind}_job_id": other.pk})
                schedule(prefix, make_settings(**{f"auto_{kind}_enabled": enabled}))
                self.assertTrue(Job.objects.filter(pk=other.pk).exists(), (kind, enabled))

    def test_own_job_is_still_cancelled(self):
        prefix = make_prefix("192.0.2.0/24")
        jobs._schedule_next_scan(prefix, make_settings(auto_scan_enabled=True))
        first = SubnetScanResult.objects.get().scan_job_id
        jobs._schedule_next_scan(prefix, make_settings(auto_scan_enabled=False))
        self.assertFalse(Job.objects.filter(pk=first).exists())


class JumphostDeleteGateTest(PingTestCase):
    def delete_used_jumphost(self, **settings):
        self.jumphost = SSHJumpHost.objects.create(name="j", host="jump.example.com", username="ping", key_file="/k")
        make_settings(default_jumphost=self.jumphost, **settings)
        self.grant("netbox_ping.delete_sshjumphost")
        self.client.post(reverse("plugins:netbox_ping:sshjumphost_delete", args=[self.jumphost.pk]))
        return SSHJumpHost.objects.filter(pk=self.jumphost.pk).exists()

    def test_denied_while_auto_remove_is_on(self):
        self.assertTrue(self.delete_used_jumphost(stale_enabled=True, stale_remove_enabled=True))
        self.grant("ipam.delete_ipaddress")
        self.client.post(reverse("plugins:netbox_ping:sshjumphost_delete", args=[self.jumphost.pk]))
        self.assertFalse(SSHJumpHost.objects.exists())

    def test_allowed_while_auto_remove_is_off(self):
        self.assertFalse(self.delete_used_jumphost())
