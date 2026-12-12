"""
Delivery of the email digest, shared by the scheduled job and the "Send Digest Now" view.

Only events created since ``PluginSettings.email_digest_since`` (set when notifications are switched on) are
eligible, so activating email never sends the accumulated history by itself. Delivery is at-least-once: events
are marked as sent only after the mail backend accepted the message.
"""

import logging
from contextlib import contextmanager
from datetime import timedelta
from typing import NamedTuple

from django.core.mail import send_mail
from django.db import connection, transaction
from django.utils import timezone

from .email import build_digest_email
from .models import PluginSettings, ScanEvent, SubnetScanResult

SENT = "sent"
EMPTY = "empty"
BUSY = "busy"
DISABLED = "disabled"

logger = logging.getLogger("netbox.netbox_ping.digest")


class DigestResult(NamedTuple):
    status: str
    events: int = 0
    high_util: int = 0


@contextmanager
def _delivery_lock():
    """One delivery at a time, so a manual and a scheduled run cannot send the same events twice."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(hashtext('netbox_ping:digest'))")
        acquired = cursor.fetchone()[0]
    try:
        yield acquired
    finally:
        if acquired:
            _release_delivery_lock()


def _release_delivery_lock():
    """
    Never raises: a failure here must not replace the delivery error, or turn a recorded delivery into a failure.
    Closing the connection ends the session, which makes PostgreSQL drop the lock.
    """
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_unlock(hashtext('netbox_ping:digest'))")
    except Exception:
        logger.warning("Could not release the digest delivery lock", exc_info=True)
        if not connection.in_atomic_block:
            connection.close()


def activation_boundary(settings):
    """
    Return the boundary, storing "now" first if notifications are on without one (switched on without ``save()``).
    """
    if settings.email_digest_since is None:
        PluginSettings.objects.filter(pk=settings.pk, email_digest_since__isnull=True).update(
            email_digest_since=timezone.now(),
        )
        settings.email_digest_since = PluginSettings.objects.values_list(
            "email_digest_since",
            flat=True,
        ).get(pk=settings.pk)
    return settings.email_digest_since


def eligible_events(since):
    return ScanEvent.objects.filter(digest_sent=False, created_at__gte=since)


def deliver_digest(recipients, from_email, *, send_empty):
    """
    Build and send one digest to ``recipients``. Raises if the mail backend does not accept it; nothing is
    marked as sent in that case. With ``send_empty`` False, nothing is sent when there is nothing to report.
    """
    with _delivery_lock() as acquired:
        if not acquired:
            return DigestResult(BUSY)

        settings = PluginSettings.load()
        if not settings.email_notifications_enabled:  # switched off since the caller checked
            return DigestResult(DISABLED)
        since = activation_boundary(settings)
        now = timezone.now()
        events = list(eligible_events(since).select_related("ip_address", "prefix").order_by("created_at"))

        threshold = settings.email_utilization_threshold
        high_util = []
        if threshold > 0:
            high_util = [
                result
                for result in SubnetScanResult.objects.select_related("prefix")
                if result.total_hosts > 0 and result.utilization >= threshold
            ]

        if not (events or high_util or send_empty):
            PluginSettings.objects.filter(pk=settings.pk).update(email_last_digest_sent=now)
            return DigestResult(EMPTY)

        interval = settings.email_digest_interval or 1440
        period_start = max(settings.email_last_digest_sent or (now - timedelta(minutes=interval)), since)
        if events:
            period_start = min(period_start, events[0].created_at)

        subject, html_body, text_body = build_digest_email(
            events,
            high_util,
            settings.email_include_details,
            period_start,
            now,
            threshold,
        )
        if not send_mail(
            subject=subject,
            message=text_body,
            from_email=from_email,
            recipient_list=recipients,
            html_message=html_body,
            fail_silently=False,
        ):
            raise RuntimeError("The mail backend did not accept the digest")

        with transaction.atomic():
            ScanEvent.objects.filter(pk__in=[event.pk for event in events]).update(digest_sent=True)
            PluginSettings.objects.filter(pk=settings.pk).update(email_last_digest_sent=now)
        return DigestResult(SENT, len(events), len(high_util))
