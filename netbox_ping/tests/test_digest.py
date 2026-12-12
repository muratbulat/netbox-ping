"""Activation boundary of the email digest, delivery semantics and the opt-in retention switch."""

from datetime import timedelta
from importlib import import_module
from smtplib import SMTPException
from unittest import mock

from django.apps import apps
from django.core import mail
from django.db import DatabaseError, InterfaceError, connection, connections
from django.test import TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from ipam.models import IPAddress

from netbox_ping import NetBoxPingConfig, digest, jobs
from netbox_ping.forms import PluginSettingsForm
from netbox_ping.models import DIGEST_BACKLOG_SINCE, PingHistory, PluginSettings, ScanEvent

from .base import PingTestCase, make_history, make_ip, make_prefix, make_result, make_settings

SEND = "netbox_ping.digest.send_mail"


def event(age=timedelta(0), address="192.0.2.9/24"):
    obj = ScanEvent.objects.create(event_type="ip_removed_stale", detail={"ip_address": address})
    if age:
        ScanEvent.objects.filter(pk=obj.pk).update(created_at=timezone.now() - age)
    return obj


def enable(**kwargs):
    """Switch notifications on the way the UI does (model save)."""
    settings = PluginSettings.load()
    settings.email_notifications_enabled = True
    settings.email_recipients = "noc@example.com"
    for name, value in kwargs.items():
        setattr(settings, name, value)
    settings.save()
    return PluginSettings.load()


def disable():
    settings = PluginSettings.load()
    settings.email_notifications_enabled = False
    settings.save()


def run_job():
    return jobs.EmailDigestJob.enqueue(immediate=True)


class BoundaryTest(PingTestCase):
    def test_new_installation_has_no_boundary(self):
        self.assertIsNone(PluginSettings.load().email_digest_since)

    def test_activation_excludes_history_and_leaves_it_untouched(self):
        old = event(timedelta(days=1), "192.0.2.1/24")
        before = ScanEvent.objects.filter(pk=old.pk).values().get()
        enable()
        event(address="192.0.2.2/24")
        run_job()
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("192.0.2.2", mail.outbox[0].body)
        self.assertNotIn("192.0.2.1", mail.outbox[0].body)
        self.assertEqual(ScanEvent.objects.filter(pk=old.pk).values().get(), before)

    def test_reenabling_starts_a_new_boundary(self):
        first = enable().email_digest_since
        disable()
        self.assertIsNone(PluginSettings.load().email_digest_since)
        event(address="192.0.2.3/24")  # recorded while switched off
        ScanEvent.objects.update(created_at=timezone.now() - timedelta(minutes=5))
        self.assertGreater(enable().email_digest_since, first)
        run_job()
        self.assertEqual(mail.outbox, [])
        self.assertFalse(ScanEvent.objects.get().digest_sent)

    def test_saving_while_enabled_keeps_the_boundary(self):
        stale_instance = PluginSettings.load()
        since = enable().email_digest_since
        stale_instance.email_notifications_enabled = True
        stale_instance.save()
        self.assertEqual(PluginSettings.load().email_digest_since, since)
        other = PluginSettings.load()
        other.email_digest_since = None
        other.save(update_fields=["ping_count"])
        self.assertEqual(PluginSettings.load().email_digest_since, since)

    def test_enabled_without_save_initialises_before_sending(self):
        event(timedelta(days=1))
        make_settings(email_notifications_enabled=True, email_recipients="noc@example.com")
        run_job()
        self.assertEqual(mail.outbox, [])
        self.assertIsNotNone(PluginSettings.load().email_digest_since)

    @override_settings(TIME_ZONE="Pacific/Auckland")
    def test_boundary_is_inclusive_and_timezone_independent(self):
        since = enable().email_digest_since
        self.assertIsNotNone(since.utcoffset())
        at, before = event(), event()
        ScanEvent.objects.filter(pk=at.pk).update(created_at=since)
        ScanEvent.objects.filter(pk=before.pk).update(created_at=since - timedelta(microseconds=1))
        self.assertEqual(list(digest.eligible_events(since).values_list("pk", flat=True)), [at.pk])


class DeliveryTest(PingTestCase):
    def setUp(self):
        super().setUp()
        enable()
        event()

    def assert_nothing_recorded(self):
        self.assertFalse(ScanEvent.objects.filter(digest_sent=True).exists())
        self.assertIsNone(PluginSettings.load().email_last_digest_sent)

    def test_failed_delivery_is_retried(self):
        since = PluginSettings.load().email_digest_since
        for failure in ({"side_effect": OSError("refused")}, {"return_value": 0}):
            with mock.patch(SEND, **failure):
                run_job()
            self.assert_nothing_recorded()
        self.assertEqual(PluginSettings.load().email_digest_since, since)
        self.assertTrue(jobs.EmailDigestJob.get_jobs().filter(status="scheduled").exists())
        run_job()
        self.assertEqual(len(mail.outbox), 1)
        self.assertFalse(ScanEvent.objects.filter(digest_sent=False).exists())

    def test_events_recorded_during_delivery_go_into_the_next_digest(self):
        def send(**kwargs):
            event(address="192.0.2.44/24")
            return 1

        with mock.patch(SEND, side_effect=send):
            run_job()
        self.assertEqual(ScanEvent.objects.filter(digest_sent=False).count(), 1)
        run_job()
        self.assertIn("192.0.2.44", mail.outbox[0].body)

    def test_only_one_delivery_at_a_time(self):
        other = connections["default"].copy()
        try:
            with other.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_lock(hashtext('netbox_ping:digest'))")
            self.assertEqual(
                digest.deliver_digest(["noc@example.com"], "a@example.com", send_empty=True).status, digest.BUSY
            )
        finally:
            other.close()
        self.assertEqual(mail.outbox, [])
        self.assert_nothing_recorded()

    def test_send_on_change_only_and_interval_are_preserved(self):
        run_job()
        sent_at = PluginSettings.load().email_last_digest_sent
        run_job()
        self.assertEqual(len(mail.outbox), 1)
        self.assertGreater(PluginSettings.load().email_last_digest_sent, sent_at)
        make_settings(email_on_change_only=False)
        run_job()
        self.assertEqual(len(mail.outbox), 2)


class ViewAndFormTest(PingTestCase):
    def post_send_now(self):
        return self.client.post(reverse("plugins:netbox_ping:send_digest"))

    def test_send_now_refuses_while_disabled_and_honours_the_boundary(self):
        self.user.is_superuser = True
        self.user.save()
        event(timedelta(days=1), "192.0.2.1/24")
        make_settings(email_recipients="noc@example.com")
        self.post_send_now()
        self.assertEqual(mail.outbox, [])
        enable()
        event(address="192.0.2.2/24")
        self.post_send_now()
        self.assertEqual(len(mail.outbox), 1)
        self.assertNotIn("192.0.2.1", mail.outbox[0].body)

    def form(self, **data):
        settings = PluginSettings.load()
        base = PluginSettingsForm(instance=settings, user=self.fresh_user())
        payload = {name: base.get_initial_for_field(field, name) for name, field in base.fields.items()}
        payload = {name: value for name, value in payload.items() if value is not None and value is not False}
        payload.update(data)
        return PluginSettingsForm(payload, instance=PluginSettings.load(), user=self.fresh_user())

    def test_backlog_needs_email_and_address_permission(self):
        self.assertIn("include_backlog", self.form(include_backlog=True).errors)
        enabled = {"email_notifications_enabled": True, "include_backlog": True}
        self.assertIn("include_backlog", self.form(**enabled).errors)

    def test_backlog_is_delivered_only_when_requested(self):
        event(timedelta(days=30), "192.0.2.1/24")
        self.grant("ipam.view_ipaddress")
        make_settings(email_recipients="noc@example.com")
        self.assertIn("1", str(self.form().fields["include_backlog"].help_text))
        form = self.form(email_notifications_enabled=True, include_backlog=True)
        self.assertTrue(form.is_valid(), form.errors)
        form.save()
        self.assertEqual(PluginSettings.load().email_digest_since, DIGEST_BACKLOG_SINCE)
        run_job()
        self.assertIn("192.0.2.1", mail.outbox[0].body)


class UpgradeMigrationTest(PingTestCase):
    def test_running_digests_continue_and_others_get_no_boundary(self):
        keep = import_module("netbox_ping.migrations.0020_pluginsettings_email_digest_since").keep_running_digests
        sent = timezone.now() - timedelta(hours=2)
        make_settings(email_notifications_enabled=False, email_last_digest_sent=sent)
        keep(apps, None)
        self.assertIsNone(PluginSettings.load().email_digest_since)
        make_settings(email_notifications_enabled=True)
        keep(apps, None)
        self.assertEqual(PluginSettings.load().email_digest_since, sent)
        make_settings(email_digest_since=None, email_last_digest_sent=None, email_digest_interval=60)
        keep(apps, None)
        age = timezone.now() - PluginSettings.load().email_digest_since
        self.assertAlmostEqual(age.total_seconds(), 3600, delta=60)


class HousekeepingDefaultTest(PingTestCase):
    def config(self, user_config):
        NetBoxPingConfig.validate(user_config, "4.7.7")
        return user_config

    def recover_after(self, config):
        make_settings(ping_history_max_records=1)
        ip = make_ip("192.0.2.1/24")
        make_history(ip), make_history(ip)
        with override_settings(PLUGINS_CONFIG={"netbox_ping": config}):
            job = jobs.ScheduleRecoveryJob.enqueue_once(interval=1440)  # the worker start path
            jobs.ScheduleRecoveryJob.handle(job)
        return PingHistory.objects.count()

    def test_missing_configuration_means_disabled(self):
        """A fresh installation, or an upgrade whose PLUGINS_CONFIG never mentions the option."""
        self.assertIs(self.config({})["housekeeping_enabled"], False)
        self.assertEqual(self.recover_after(self.config({})), 2)

    def test_explicit_configuration_is_respected(self):
        self.assertIs(self.config({"housekeeping_enabled": True})["housekeeping_enabled"], True)
        self.assertEqual(self.recover_after({"housekeeping_enabled": True}), 1)

    def test_invalid_values_do_not_enable(self):
        for value in ("True", "yes", 1, [True], None):
            with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": value}}):
                self.assertFalse(jobs._retention_allowed(), value)

    def test_settings_page_shows_the_effective_state(self):
        self.grant("netbox_ping.view_pluginsettings")
        for value, text in ((False, "Housekeeping: disabled."), (True, "Housekeeping: enabled.")):
            with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": value}}):
                self.assertContains(self.client.get(reverse("plugins:netbox_ping:settings")), text)

    def test_independent_of_automatic_ip_removal(self):
        """Retention off does not stop auto-remove, and retention on does not start it."""
        prefix = make_prefix("192.0.2.0/24")
        for retention, remove, survives in ((False, True, False), (True, False, True)):
            settings = make_settings(
                auto_scan_enabled=True,
                stale_enabled=True,
                stale_remove_enabled=remove,
                stale_scans_threshold=1,
                stale_days_threshold=0,
                stale_remove_days=1,
            )
            ip = make_ip("192.0.2.5/24")
            old = timezone.now() - timedelta(days=30)
            make_result(ip, is_reachable=False, is_stale=True, consecutive_down_count=9, last_seen=old)
            with override_settings(PLUGINS_CONFIG={"netbox_ping": {"housekeeping_enabled": retention}}):
                jobs.PrefixScanJob.enqueue(data={"prefix_id": prefix.pk}, immediate=True)
            self.assertIs(IPAddress.objects.filter(pk=ip.pk).exists(), survives, (retention, remove, settings.pk))
            IPAddress.objects.all().delete()


class StaleSnapshotTest(PingTestCase):
    def test_a_job_with_an_old_snapshot_keeps_the_new_boundary(self):
        snapshot = PluginSettings.load()  # taken while notifications were off
        since = enable().email_digest_since
        jobs._schedule_next_digest(snapshot)
        current = PluginSettings.load()
        self.assertEqual(current.email_digest_since, since)
        self.assertIsNotNone(current.next_digest_at)
        self.assertTrue(jobs.EmailDigestJob.get_jobs().filter(status="scheduled").exists())

    def test_disabled_between_check_and_delivery(self):
        event()
        result = digest.deliver_digest(["noc@example.com"], "a@example.com", send_empty=True)
        self.assertEqual(result.status, digest.DISABLED)
        self.assertEqual(mail.outbox, [])
        self.assertIsNone(PluginSettings.load().email_digest_since)


class DroppedConnectionTest(TransactionTestCase):
    """The database connection is really closed during delivery, so releasing the lock fails."""

    def setUp(self):
        enable()
        event(address="192.0.2.40/24")

    def deliver(self, send):
        with mock.patch(SEND, send), self.assertLogs("netbox.netbox_ping.digest", "WARNING"):
            return digest.deliver_digest(["noc@example.com"], "netbox@example.com", send_empty=False)

    def assert_lock_free(self):
        other = connections.create_connection("default")
        try:
            with other.cursor() as cursor:
                cursor.execute("SELECT pg_try_advisory_lock(hashtext('netbox_ping:digest'))")
                self.assertTrue(cursor.fetchone()[0])
        finally:
            other.close()

    def test_send_error_is_not_masked(self):
        def drop_and_fail(**kwargs):
            connection.connection.close()
            raise SMTPException("synthetic refusal")

        with self.assertRaisesMessage(SMTPException, "synthetic refusal"):
            self.deliver(drop_and_fail)
        connection.close()
        self.assertFalse(ScanEvent.objects.get().digest_sent)
        self.assert_lock_free()

    def test_unrecorded_delivery_leaves_events_unsent(self):
        def drop_after_accepting(**kwargs):
            connection.connection.close()
            return 1

        with self.assertRaises((DatabaseError, InterfaceError)):
            self.deliver(drop_after_accepting)
        connection.close()
        self.assertFalse(ScanEvent.objects.get().digest_sent)
        self.assert_lock_free()

    def test_failed_release_does_not_fail_a_recorded_delivery(self):
        def send(**kwargs):
            return 1

        def broken_unlock(execute, sql, params, many, context):
            if "pg_advisory_unlock" in sql:
                raise InterfaceError("synthetic: connection lost")
            return execute(sql, params, many, context)

        with connection.execute_wrapper(broken_unlock):
            result = self.deliver(mock.Mock(side_effect=send))
        self.assertEqual(result.status, digest.SENT)
        self.assertTrue(ScanEvent.objects.get().digest_sent)
        self.assert_lock_free()
