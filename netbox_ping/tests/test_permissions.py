"""Permission matrix for actions, settings, jumphosts, API, reports and tabs."""

from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

from core.models import Job
from ipam.models import IPAddress

from netbox_ping import utils
from netbox_ping import jobs
from netbox_ping.models import (
    PingHistory,
    PingResult,
    PluginSettings,
    PrefixSchedule,
    ScanEvent,
    SSHJumpHost,
    SubnetScanResult,
    UptimeReset,
)

from .base import UP, PingTestCase, make_history, make_ip, make_prefix, make_result, make_settings


def url(name, *args):
    return reverse(f"plugins:netbox_ping:{name}", args=args)


def api(name, *args):
    return reverse(f"plugins-api:netbox_ping-api:{name}", args=args)


class Base(PingTestCase):
    def setUp(self):
        super().setUp()
        self.ip = make_ip("192.0.2.1/24")
        self.hidden_ip = make_ip("198.51.100.7/24")
        self.prefix = make_prefix("192.0.2.0/28")
        self.hidden_prefix = make_prefix("198.51.100.0/28")

    def grant_view_ip(self):
        self.grant("ipam.view_ipaddress", constraints={"pk": self.ip.pk})

    def grant_view_prefix(self):
        self.grant("ipam.view_prefix", constraints={"pk": self.prefix.pk})


class SinglePingTest(Base):
    def test_get_is_405(self):
        self.grant_view_ip()
        self.grant("netbox_ping.add_pinghistory")
        self.assertHttpStatus(self.client.get(url("ip_ping", self.ip.pk)), 405)
        self.assertFalse(Job.objects.exists())

    def test_without_action_permission(self):
        self.grant_view_ip()
        self.grant("netbox_ping.view_pingresult", "netbox_ping.view_pinghistory")
        self.assertHttpStatus(self.client.post(url("ip_ping", self.ip.pk)), 403)
        self.assertFalse(Job.objects.exists())

    def test_without_view_on_ip(self):
        self.grant("netbox_ping.add_pinghistory")
        self.assertHttpStatus(self.client.post(url("ip_ping", self.ip.pk)), 404)
        self.assertFalse(Job.objects.exists())

    def test_constrained_negative(self):
        self.grant_view_ip()
        self.grant("netbox_ping.add_pinghistory")
        self.assertHttpStatus(self.client.post(url("ip_ping", self.hidden_ip.pk)), 404)
        self.assertFalse(Job.objects.exists())

    def test_post_enqueues_job(self):
        self.grant_view_ip()
        self.grant("netbox_ping.add_pinghistory")
        self.assertHttpStatus(self.client.post(url("ip_ping", self.ip.pk)), 302)
        job = Job.objects.get()
        self.assertEqual(job.user, self.user)
        self.assertEqual(self.ping.calls, [], "must not ping inside the request")

    def test_job_runs_end_to_end(self):
        job = jobs.SingleIPPingJob.enqueue(data={"ip_address_id": self.ip.pk}, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, "completed", job.error)
        self.assertTrue(PingResult.objects.filter(ip_address=self.ip).exists())


class PrefixActionTest(Base):
    def _check(self, name, perms):
        target = url(name, self.prefix.pk)
        self.grant_view_prefix()
        self.assertHttpStatus(self.client.post(target), 403)
        for perm in perms:
            self.grant(perm)
        self.assertHttpStatus(self.client.get(target), 405)
        self.assertHttpStatus(self.client.post(url(name, self.hidden_prefix.pk)), 404)
        self.assertFalse(Job.objects.exists())
        self.assertHttpStatus(self.client.post(target), 302)
        job = Job.objects.get()
        self.assertEqual(job.user, self.user)
        self.assertEqual(self.ping.calls, [])

    def test_scan(self):
        self._check("prefix_scan", ["netbox_ping.add_pinghistory"])

    def test_discover(self):
        self._check("prefix_discover", ["netbox_ping.add_pingresult", "ipam.add_ipaddress"])

    def test_discover_needs_both_permissions(self):
        self.grant_view_prefix()
        for perm in ("netbox_ping.add_pingresult", "ipam.add_ipaddress"):
            with self.subTest(only=perm):
                self.grant(perm)
                self.assertHttpStatus(self.client.post(url("prefix_discover", self.prefix.pk)), 403)
                self.remove_permissions(perm)
                # remove_permissions matches by action/type, also valid for grant()
                self.user = self.fresh_user()
        self.assertFalse(Job.objects.exists())

    def test_discover_oversized_ipv6_rejected(self):
        big = make_prefix("2001:db8:1::/64")
        self.grant("ipam.view_prefix", "netbox_ping.add_pingresult", "ipam.add_ipaddress")
        with patch("netbox_ping.utils.iter_discovery_hosts", side_effect=AssertionError("enumerated")):
            self.assertHttpStatus(self.client.post(url("prefix_discover", big.pk)), 302)
            self.client.post(url("bulk_prefix_discover"), {"pk": [big.pk]})
        self.assertFalse(Job.objects.exists())

    def test_bulk_without_permission(self):
        self.grant("ipam.view_prefix")
        for name in ("bulk_prefix_scan", "bulk_prefix_discover"):
            with self.subTest(name=name):
                self.assertHttpStatus(self.client.post(url(name), {"pk": [self.prefix.pk]}), 403)
        self.assertFalse(Job.objects.exists())

    def test_bulk_no_selection_does_nothing(self):
        self.grant(
            "ipam.view_prefix", "netbox_ping.add_pinghistory", "netbox_ping.add_pingresult", "ipam.add_ipaddress"
        )
        for name in ("bulk_prefix_scan", "bulk_prefix_discover"):
            for data in ({}, {"pk": ["abc"]}, {"_all": "true"}):
                with self.subTest(name=name, data=data):
                    self.assertHttpStatus(self.client.post(url(name), data), 302)
            self.assertHttpStatus(self.client.get(url(name)), 405)
        self.assertFalse(Job.objects.exists())

    def test_bulk_only_visible_selected(self):
        self.grant_view_prefix()
        self.grant("netbox_ping.add_pinghistory", "netbox_ping.add_pingresult", "ipam.add_ipaddress")
        for name in ("bulk_prefix_scan", "bulk_prefix_discover"):
            with self.subTest(name=name):
                Job.objects.all().delete()
                self.client.post(url(name), {"pk": [self.prefix.pk, self.hidden_prefix.pk]})
                self.assertEqual(Job.objects.count(), 1)
                self.assertIn("192.0.2.0/28", Job.objects.get().name)

    def test_external_return_url_ignored(self):
        self.grant_view_prefix()
        self.grant("netbox_ping.add_pinghistory")
        response = self.client.post(url("prefix_scan", self.prefix.pk), {"return_url": "https://example.com/x"})
        self.assertNotIn("example.com", response["Location"])


class ViewResultAndHistoryTest(Base):
    def setUp(self):
        super().setUp()
        self.visible = make_result(self.ip, dns_name="visible.example.com")
        self.hidden = make_result(self.hidden_ip, dns_name="hidden.example.com")
        self.h_visible = make_history(self.ip, dns_name="visible.example.com")
        self.h_hidden = make_history(self.hidden_ip, dns_name="hidden.example.com")

    def test_result_hidden_without_ip_view_permission(self):
        self.grant("netbox_ping.view_pingresult")
        self.assertHttpStatus(self.client.get(url("pingresult", self.visible.pk)), 404)
        self.assertNotContains(self.client.get(url("pingresult_list")), "visible.example.com")

    def test_constrained(self):
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model, ok, no in (
            ("pingresult", self.visible, self.hidden),
            ("pinghistory", self.h_visible, self.h_hidden),
        ):
            with self.subTest(model=model):
                self.grant(f"netbox_ping.view_{model}", constraints={"pk": ok.pk})
                self.assertHttpStatus(self.client.get(url(model, ok.pk)), 200)
                self.assertHttpStatus(self.client.get(url(model, no.pk)), 404)
                response = self.client.get(url(f"{model}_list"))
                self.assertContains(response, "visible.example.com")
                self.assertNotContains(response, "hidden.example.com")
                export = self.client.get(url(f"{model}_list") + "?export")
                self.assertNotContains(export, "hidden.example.com")

    def test_history_not_shown_on_tab_without_permission(self):
        self.grant_view_ip()
        self.grant("netbox_ping.view_pingresult")
        PingHistory.objects.filter(pk=self.h_visible.pk).update(dns_name="history-only.example.com")
        response = self.client.get(reverse("ipam:ipaddress_ping", args=[self.ip.pk]))
        self.assertHttpStatus(response, 200)
        self.assertNotContains(response, "history-only.example.com")
        self.grant("netbox_ping.view_pinghistory")
        response = self.client.get(reverse("ipam:ipaddress_ping", args=[self.ip.pk]))
        self.assertContains(response, "history-only.example.com")


class TabTest(Base):
    def setUp(self):
        super().setUp()
        self.second = make_ip("192.0.2.2/24")
        make_result(self.ip, dns_name="visible.example.com")
        make_result(self.second, dns_name="hidden.example.com")

    def test_prefix_tab_hides_restricted_ips(self):
        self.grant_view_prefix()
        self.grant_view_ip()
        self.grant("netbox_ping.view_pingresult")
        response = self.client.get(reverse("ipam:prefix_ping", args=[self.prefix.pk]))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, "visible.example.com")
        self.assertNotContains(response, "hidden.example.com")
        self.assertNotContains(response, url("prefix_scan", self.prefix.pk))
        self.assertNotContains(response, url("prefix_discover", self.prefix.pk))
        self.assertHttpStatus(self.client.get(reverse("ipam:prefix_ping", args=[self.hidden_prefix.pk])), 404)

    def test_prefix_tab_buttons_with_permissions(self):
        self.grant_view_prefix()
        self.grant(
            "netbox_ping.view_pingresult",
            "netbox_ping.add_pinghistory",
            "netbox_ping.add_pingresult",
            "ipam.add_ipaddress",
        )
        response = self.client.get(reverse("ipam:prefix_ping", args=[self.prefix.pk]))
        self.assertContains(response, url("prefix_scan", self.prefix.pk))
        self.assertContains(response, url("prefix_discover", self.prefix.pk))

    def test_tabs_without_view_pingresult(self):
        self.grant_view_prefix()
        self.grant_view_ip()
        for name, obj in (("ipam:prefix_ping", self.prefix), ("ipam:ipaddress_ping", self.ip)):
            with self.subTest(name=name):
                response = self.client.get(reverse(name, args=[obj.pk]))
                self.assertNotContains(response, "visible.example.com", status_code=response.status_code)

    def test_ip_tab_and_detail_page(self):
        self.grant_view_ip()
        self.grant("netbox_ping.view_pingresult", constraints={"ip_address_id": self.second.pk})
        self.assertHttpStatus(self.client.get(reverse("ipam:ipaddress_ping", args=[self.second.pk])), 404)
        for target in (reverse("ipam:ipaddress_ping", args=[self.ip.pk]), self.ip.get_absolute_url()):
            with self.subTest(url=target):
                response = self.client.get(target)
                self.assertHttpStatus(response, 200)
                self.assertNotContains(response, "visible.example.com")
                self.assertNotContains(response, url("ip_ping", self.ip.pk))

    def test_core_pages_render(self):
        self.grant(
            "ipam.view_prefix",
            "ipam.view_ipaddress",
            "netbox_ping.view_pingresult",
            "netbox_ping.view_subnetscanresult",
            "netbox_ping.add_pinghistory",
        )
        SubnetScanResult.objects.create(prefix=self.prefix, total_hosts=14, hosts_up=2)
        for target in (
            reverse("ipam:prefix_list"),
            reverse("ipam:ipaddress_list"),
            self.prefix.get_absolute_url(),
            self.ip.get_absolute_url(),
        ):
            with self.subTest(url=target):
                self.assertHttpStatus(self.client.get(target), 200)


class SettingsTest(Base):
    def form_data(self, **overrides):
        from django.forms.models import model_to_dict

        from netbox_ping.forms import PluginSettingsForm

        values = model_to_dict(PluginSettings.load(), fields=PluginSettingsForm.Meta.fields)
        values.update(overrides)
        return {k: v for k, v in values.items() if v is not None and v is not False}

    def test_read_and_change(self):
        target = url("settings")
        self.assertHttpStatus(self.client.get(target), 403)
        self.grant("netbox_ping.view_pluginsettings")
        self.assertHttpStatus(self.client.get(target), 200)
        self.assertHttpStatus(self.client.post(target, self.form_data(ping_count=3)), 403)
        self.assertEqual(PluginSettings.load().ping_count, 2)
        self.grant("netbox_ping.change_pluginsettings")
        self.assertHttpStatus(self.client.post(target, self.form_data(ping_count=3)), 302)
        self.assertEqual(PluginSettings.load().ping_count, 3)

    def test_test_email_and_digest_need_change(self):
        self.grant("netbox_ping.view_pluginsettings")
        with patch("django.core.mail.send_mail") as send:
            for name in ("test_email", "send_digest"):
                self.assertHttpStatus(self.client.post(url(name)), 403)
            send.assert_not_called()

    def test_stale_remove_requires_confirm_and_delete_perm(self):
        target = url("settings")
        self.grant("netbox_ping.view_pluginsettings", "netbox_ping.change_pluginsettings")
        cases = (
            ("neither", False, False),
            ("confirm only", False, True),
            ("delete perm only", True, False),
        )
        for label, has_delete, confirm in cases:
            with self.subTest(case=label):
                if has_delete:
                    self.grant("ipam.delete_ipaddress")
                data = self.form_data(stale_remove_enabled=True, confirm_stale_remove=confirm)
                self.assertHttpStatus(self.client.post(target, data), 200)
                self.assertFalse(PluginSettings.load().stale_remove_enabled)
        data = self.form_data(stale_remove_enabled=True, confirm_stale_remove=True)
        self.assertHttpStatus(self.client.post(target, data), 302)
        self.assertTrue(PluginSettings.load().stale_remove_enabled)

    def test_already_enabled_saves_without_confirm(self):
        make_settings(stale_remove_enabled=True)
        self.grant("netbox_ping.view_pluginsettings", "netbox_ping.change_pluginsettings")
        self.assertHttpStatus(self.client.post(url("settings"), self.form_data()), 302)


class ScheduleTest(Base):
    data = {
        "scan_mode": "custom_off",
        "scan_interval": 60,
        "discover_mode": "custom_off",
        "discover_interval": 1440,
        "stale_mode": "exclude",
        "ping_mode": "force_local",
    }

    def test_matrix(self):
        target = url("prefix_schedule", self.prefix.pk)
        self.grant_view_prefix()
        self.assertHttpStatus(self.client.post(target, self.data), 403)
        self.grant("netbox_ping.change_prefixschedule")
        self.assertHttpStatus(self.client.get(target), 405)
        self.client.post(target, self.data)
        self.assertFalse(PrefixSchedule.objects.exists(), "creating needs add_prefixschedule")
        self.grant("netbox_ping.add_prefixschedule")
        self.assertHttpStatus(self.client.post(url("prefix_schedule", self.hidden_prefix.pk), self.data), 404)
        self.assertHttpStatus(self.client.post(target, self.data), 302)
        self.assertEqual(PrefixSchedule.objects.get().stale_mode, "exclude")


class JumphostTest(Base):
    data = {
        "name": "jh1",
        "host": "jump.example.com",
        "port": 22,
        "username": "netbox",
        "key_file": "/nonexistent/key",
        "known_hosts_file": "",
        "description": "",
    }

    def test_crud_matrix(self):
        directory = self.data["key_file"].rsplit("/", 1)[0]
        with override_settings(PLUGINS_CONFIG={"netbox_ping": {"ssh_key_directory": directory}}):
            self._crud_matrix()

    def _crud_matrix(self):
        self.assertHttpStatus(self.client.get(url("sshjumphost_list")), 403)
        self.assertHttpStatus(self.client.post(url("sshjumphost_add"), self.data), 403)
        self.grant("netbox_ping.view_sshjumphost")
        self.assertHttpStatus(self.client.get(url("sshjumphost_list")), 200)
        self.assertHttpStatus(self.client.post(url("sshjumphost_add"), self.data), 403)
        self.assertFalse(SSHJumpHost.objects.exists())
        self.grant("netbox_ping.add_sshjumphost")
        self.assertHttpStatus(self.client.get(url("sshjumphost_add")), 200)
        self.assertHttpStatus(self.client.post(url("sshjumphost_add"), self.data), 302)
        jumphost = SSHJumpHost.objects.get()

        edit = url("sshjumphost_edit", jumphost.pk)
        self.assertHttpStatus(self.client.post(edit, {**self.data, "name": "jh2"}), 403)
        self.grant("netbox_ping.change_sshjumphost")
        self.assertHttpStatus(self.client.get(edit), 200)
        self.assertHttpStatus(self.client.post(edit, {**self.data, "name": "jh2"}), 302)

        delete = url("sshjumphost_delete", jumphost.pk)
        self.assertHttpStatus(self.client.post(delete), 403)
        self.grant("netbox_ping.delete_sshjumphost")
        self.assertHttpStatus(self.client.get(delete), 200)
        self.assertTrue(SSHJumpHost.objects.exists(), "GET must not delete")
        self.assertHttpStatus(self.client.post(delete), 302)
        self.assertFalse(SSHJumpHost.objects.exists())


class UptimeResetTest(Base):
    def setUp(self):
        super().setUp()
        self.result = make_result(self.ip)
        make_result(self.hidden_ip)

    def test_view(self):
        self.grant_view_ip()
        data = {"reason": "synthetic reassignment"}
        self.assertHttpStatus(self.client.post(url("ip_reset_uptime", self.ip.pk), data), 403)
        self.grant("netbox_ping.change_pingresult")
        self.assertHttpStatus(self.client.get(url("ip_reset_uptime", self.ip.pk)), 405)
        self.assertHttpStatus(self.client.post(url("ip_reset_uptime", self.hidden_ip.pk), data), 404)
        self.client.post(url("ip_reset_uptime", self.ip.pk), {"reason": "x"})
        self.assertFalse(UptimeReset.objects.exists())
        self.assertHttpStatus(self.client.post(url("ip_reset_uptime", self.ip.pk), data), 302)
        self.assertEqual(UptimeReset.objects.get().ip_address, self.ip)

    def test_api(self):
        target = reverse("plugins-api:netbox_ping-api:pingresult-reset-uptime", args=[self.result.pk])
        data = {"reason": "synthetic reassignment"}
        self.grant_view_ip()
        self.grant("netbox_ping.view_pingresult")
        self.assertHttpStatus(self.client.post(target, data, content_type="application/json"), 403)
        self.grant("netbox_ping.change_pingresult", constraints={"pk": self.result.pk})
        other = PingResult.objects.get(ip_address=self.hidden_ip)
        other_url = reverse("plugins-api:netbox_ping-api:pingresult-reset-uptime", args=[other.pk])
        self.assertHttpStatus(self.client.post(other_url, data, content_type="application/json"), 404)
        self.assertHttpStatus(self.client.post(target, data, content_type="application/json"), 200)
        self.assertEqual(UptimeReset.objects.get().ip_address, self.ip)


class APITest(Base):
    def setUp(self):
        super().setUp()
        self.objects = {
            "pingresult": (make_result(self.ip), make_result(self.hidden_ip)),
            "pinghistory": (make_history(self.ip), make_history(self.hidden_ip)),
            "subnetscanresult": (
                SubnetScanResult.objects.create(prefix=self.prefix),
                SubnetScanResult.objects.create(prefix=self.hidden_prefix),
            ),
        }

    def test_read_delete_only(self):
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model, (ok, no) in self.objects.items():
            with self.subTest(model=model):
                listing, detail = api(f"{model}-list"), api(f"{model}-detail", ok.pk)
                self.assertHttpStatus(self.client.get(listing), 403)
                self.grant(f"netbox_ping.view_{model}", constraints={"pk": ok.pk})
                response = self.client.get(listing)
                self.assertHttpStatus(response, 200)
                self.assertEqual([r["id"] for r in response.json()["results"]], [ok.pk])
                self.assertHttpStatus(self.client.get(detail), 200)
                self.assertHttpStatus(self.client.get(api(f"{model}-detail", no.pk)), 404)
                self.assertHttpStatus(self.client.delete(detail), 403)

                self.grant(f"netbox_ping.add_{model}", f"netbox_ping.change_{model}")
                self.assertHttpStatus(self.client.post(listing, {}, content_type="application/json"), 405)
                for method in (self.client.put, self.client.patch):
                    self.assertHttpStatus(method(detail, {}, content_type="application/json"), 405)

                self.grant(f"netbox_ping.delete_{model}", constraints={"pk": ok.pk})
                self.assertIn(self.client.delete(api(f"{model}-detail", no.pk)).status_code, (403, 404))
                self.assertTrue(type(no).objects.filter(pk=no.pk).exists())
                self.assertHttpStatus(self.client.delete(detail), 204)

    def test_uptime_resets_restricted_and_read_only(self):
        for ip in (self.ip, self.hidden_ip):
            UptimeReset.objects.create(ip_address=ip, reason="synthetic")
        listing = api("uptimereset-list")
        self.assertHttpStatus(self.client.get(listing), 403)
        self.grant("netbox_ping.view_uptimereset")
        self.grant_view_ip()
        response = self.client.get(listing)
        self.assertHttpStatus(response, 200)
        self.assertEqual([r["ip_address"] for r in response.json()["results"]], [self.ip.pk])
        self.grant("netbox_ping.add_uptimereset")
        self.assertHttpStatus(self.client.post(listing, {}, content_type="application/json"), 405)


class AuditReportTest(Base):
    def setUp(self):
        super().setUp()
        for ip in (self.ip, self.hidden_ip):
            make_result(ip)
            make_history(ip)
            UptimeReset.objects.create(ip_address=ip, reason="synthetic")
            ScanEvent.objects.create(event_type="ip_went_down", ip_address=ip, detail={})
        from django.utils import timezone

        from netbox_ping.models import DnsHistory

        for ip in (self.ip, self.hidden_ip):
            DnsHistory.objects.create(ip_address=ip, new_dns_name="n.example.com", changed_at=timezone.now())
        for prefix in (self.prefix, self.hidden_prefix):
            SubnetScanResult.objects.create(prefix=prefix, last_scanned=timezone.now())

    def test_requires_permission(self):
        self.assertHttpStatus(self.client.get(url("audit_report")), 403)

    def test_rows_limited_to_visible_objects(self):
        self.grant("netbox_ping.view_pinghistory", "netbox_ping.view_pingresult", "netbox_ping.view_subnetscanresult")
        self.grant_view_ip()
        self.grant_view_prefix()
        for report in ("sla", "incidents", "resets", "coverage"):
            for suffix in ("", "&export=csv", "&export=pdf"):
                with self.subTest(report=report, export=suffix):
                    response = self.client.get(url("audit_report") + f"?report={report}{suffix}")
                    self.assertHttpStatus(response, 200)
                    self.assertContains(response, "192.0.2.")
                    self.assertNotContains(response, "198.51.100.")


class JobExecutionPermissionTest(Base):
    """Jobs re-check the enqueuing user's permissions at run time."""

    def _run_scan(self, user, prefix=None, cls=None):
        from netbox_ping.jobs import PrefixScanJob

        prefix = prefix or self.prefix
        job = (cls or PrefixScanJob).enqueue(user=user, data={"prefix_id": prefix.pk, "manual": True}, immediate=True)
        job.refresh_from_db()
        return job

    def test_ensure_user_may_run(self):
        from django.core.exceptions import PermissionDenied

        utils.ensure_user_may_run(None, self.prefix, "scan")
        with self.assertRaises(PermissionDenied):
            utils.ensure_user_may_run(self.user, self.prefix, "scan")
        self.grant_view_prefix()
        with self.assertRaises(PermissionDenied):
            utils.ensure_user_may_run(self.fresh_user(), self.prefix, "scan")
        self.grant("netbox_ping.add_pinghistory")
        utils.ensure_user_may_run(self.fresh_user(), self.prefix, "scan")
        with self.assertRaises(PermissionDenied):
            utils.ensure_user_may_run(self.fresh_user(), self.hidden_prefix, "scan")
        inactive = self.fresh_user()
        inactive.is_active = False
        with self.assertRaises(PermissionDenied):
            utils.ensure_user_may_run(inactive, self.prefix, "scan")

    def test_scan_job_denied(self):
        self.grant_view_prefix()
        job = self._run_scan(self.fresh_user())
        self.assertEqual(job.status, "failed")
        self.assertIn("lacks permission", job.error)
        self.assertEqual(self.ping.calls, [])

    def test_scan_job_permission_revoked_for_object(self):
        self.grant_view_prefix()
        self.grant("netbox_ping.add_pinghistory")
        job = self._run_scan(self.fresh_user(), prefix=self.hidden_prefix)
        self.assertEqual(job.status, "failed")
        self.assertEqual(self.ping.calls, [])

    def test_scan_job_allowed(self):
        self.grant_view_prefix()
        self.grant("netbox_ping.add_pinghistory")
        self.ping.default = UP
        job = self._run_scan(self.fresh_user())
        self.assertEqual(job.status, "completed", job.error)
        self.assertEqual(self.ping.calls, ["192.0.2.1"])

    def test_discover_job_denied(self):
        from netbox_ping.jobs import PrefixDiscoverJob

        self.grant_view_prefix()
        self.grant("netbox_ping.add_pinghistory", "netbox_ping.add_pingresult")
        job = self._run_scan(self.fresh_user(), cls=PrefixDiscoverJob)
        self.assertEqual(job.status, "failed")
        self.assertEqual(self.ping.calls, [])
        self.assertEqual(IPAddress.objects.count(), 2)

    def test_single_ping_execution_denied(self):
        from django.core.exceptions import PermissionDenied

        with self.assertRaises(PermissionDenied):
            utils.execute_single_ping(self.ip, make_settings(), user=self.user)
        self.assertEqual(self.ping.calls, [])
        self.assertFalse(PingResult.objects.exists())

    def test_single_ping_execution_allowed(self):
        self.grant_view_ip()
        self.grant("netbox_ping.add_pinghistory")
        self.ping.default = UP
        result = utils.execute_single_ping(self.ip, make_settings(), user=self.fresh_user())
        self.assertTrue(result["is_reachable"])
        self.assertTrue(PingResult.objects.get().is_reachable)
