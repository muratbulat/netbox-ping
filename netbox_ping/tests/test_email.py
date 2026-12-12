"""Digest rendering from real ScanEvent rows."""

from datetime import timedelta

from django.core import mail
from django.utils import timezone

from core.models import Job

from netbox_ping import jobs
from netbox_ping.email import build_digest_email
from netbox_ping.models import ScanEvent

from .base import PingTestCase, make_ip, make_prefix, make_settings


def render(events):
    now = timezone.now()
    return build_digest_email(list(events), [], True, now - timedelta(hours=1), now, 90)


class DigestTest(PingTestCase):
    def test_removal_event_without_ip_object(self):
        prefix = make_prefix("192.0.2.0/24")
        ip = make_ip("192.0.2.10/24")
        ScanEvent.objects.create(
            event_type="ip_removed_stale",
            prefix=prefix,
            ip_address=None,
            detail={"ip_address": str(ip.address), "dns_name": "gone.example.com"},
        )
        ip.delete()
        _, html, text = render(ScanEvent.objects.select_related("ip_address", "prefix"))
        for body in (html, text):
            self.assertIn("192.0.2.10 (gone.example.com)", body)
            self.assertNotIn("Unknown", body)

    def test_malformed_detail(self):
        prefix = make_prefix("192.0.2.0/24")
        types = ("ip_removed_stale", "ip_went_down", "dns_changed")
        for detail in (["a"], "text", 5, {}, {"ip_address": 7}, {"ip_address": None}):
            for event_type in types:
                ScanEvent.objects.create(event_type=event_type, prefix=prefix, detail=detail)
        events = list(ScanEvent.objects.select_related("ip_address", "prefix"))
        events.append(ScanEvent(event_type="ip_removed_stale", detail=None, created_at=timezone.now()))
        events.append(ScanEvent(event_type="dns_changed", detail=None, created_at=timezone.now()))
        subject, html, text = render(events)
        self.assertIn("removed", subject)
        self.assertIn("Unknown", text)
        self.assertIn("Unknown", html)

    def test_old_format_events(self):
        prefix = make_prefix("192.0.2.0/24")
        ip = make_ip("192.0.2.10/24")
        ScanEvent.objects.create(event_type="ip_went_down", prefix=prefix, ip_address=ip, detail={})
        ScanEvent.objects.create(event_type="ip_removed_stale", prefix=None, detail={"dns_name": "o.example.com"})
        _, html, text = render(ScanEvent.objects.select_related("ip_address", "prefix").order_by("created_at"))
        self.assertIn("192.0.2.10", html)
        self.assertIn("o.example.com", text)

    def run_digest_job(self):
        make_settings(
            email_notifications_enabled=True,
            email_recipients="noc@example.com",
            email_digest_since=timezone.now() - timedelta(minutes=5),
        )
        ScanEvent.objects.create(event_type="ip_removed_stale", detail={"ip_address": "192.0.2.9/24"})
        return jobs.EmailDigestJob.enqueue(immediate=True)

    def test_digest_job_sends_once_to_locmem(self):
        self.run_digest_job()
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("192.0.2.9", mail.outbox[0].body)
        self.assertFalse(ScanEvent.objects.filter(digest_sent=False).exists())
        self.assertEqual(Job.objects.filter(name=jobs.EmailDigestJob.name, status="scheduled").count(), 1)

    def test_digest_job_keeps_its_own_record(self):
        """Scheduling the next digest must not delete the job that is running."""
        job = self.run_digest_job()
        self.assertTrue(Job.objects.filter(pk=job.pk).exists(), "running digest job record was deleted")
