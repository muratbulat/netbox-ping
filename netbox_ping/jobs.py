"""
Background jobs for netbox-ping.

Execution / permission model
----------------------------
* **User-initiated jobs** (manual scan/discover/single ping from the UI or API) are enqueued with
  ``user=request.user``. At run time the job re-checks with :func:`netbox_ping.utils.ensure_user_may_run` that
  the user is still active, can still *view* the target object (``Model.objects.restrict(user, 'view')``) and
  holds the model permissions of :data:`netbox_ping.utils.ACTION_PERMISSIONS`. If not, the job fails cleanly.
* **Scheduled jobs** (self-rescheduled scans/discoveries, ``ScheduleRecoveryJob``, ``EmailDigestJob``) have
  ``job.user = None`` and run as the plugin's *system* actor. They are only created by the plugin itself from
  administrator-controlled configuration (PluginSettings / PrefixSchedule, which require plugin permissions to
  edit), so no per-user object permission applies; their scope is bounded by that configuration
  (``max_prefix_size``, discovery target limit, stale-removal safeguards).
* Expected failures (permission denied, discovery target too large, SSH unavailable without fallback, IP or
  prefix deleted) mark the job as *failed* with a readable ``job.error`` instead of an error traceback.
"""

import logging
from datetime import timedelta

from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from netbox.plugins import get_plugin_config
from netbox.jobs import JobRunner, system_job

from .models import PluginSettings
from .utils import ensure_user_may_run

try:  # NetBox >= 4.x
    from core.exceptions import JobFailed
except ImportError:  # pragma: no cover - very old NetBox
    class JobFailed(Exception):
        pass

logger = logging.getLogger('netbox.netbox_ping')


SCAN_JOB_TIMEOUT = 1800


def _resolve_jumphost(prefix, settings):
    """
    Returns (SSHJumpHost|None, fallback_to_local: bool).
    None means: use local ping. Kept for backward compatibility; see utils.resolve_jumphost.
    """
    from .utils import resolve_jumphost
    return resolve_jumphost(prefix, settings)


def _fail(runner, message):
    """Mark the running job as failed with a user-readable message (no traceback)."""
    runner.logger.error(message)
    runner.job.error = message
    raise JobFailed(message)


def _within_auto_schedule(prefix, settings):
    """False if global scheduling must skip the prefix because of ``max_prefix_size``."""
    from ipam.models import Prefix

    from .utils import auto_schedule_filter

    return Prefix.objects.filter(auto_schedule_filter(settings), pk=prefix.pk).exists()


def _current_user(runner):
    """
    Reload the job's user: the pickled instance carries the permissions held at enqueue time. A deleted or
    deactivated user fails the job; it never falls back to the system actor.
    """
    from django.contrib.auth import get_user_model

    if runner.job.user_id is None:
        return None
    user = get_user_model().objects.filter(pk=runner.job.user_id, is_active=True).first()
    if user is None:
        _fail(runner, 'The user who started this job is no longer active.')
    return user


def _retention_allowed():
    """Whether jobs may delete or expire stored records. Only a literal True counts, so a typo keeps the data."""
    return get_plugin_config('netbox_ping', 'housekeeping_enabled') is True


def _cancel_tracked_job(job_class, job_id):
    """
    Delete the queued job recorded for a prefix. The stored ID is a plain integer, so the name is checked as well:
    it must never remove a job that does not belong to ``job_class``.
    """
    from core.models import Job as CoreJob

    CoreJob.objects.filter(
        pk=job_id, name__startswith=job_class.name, status__in=['pending', 'scheduled'],
    ).delete()


def _job_is_active(job_id, statuses):
    """True if the job is in ``statuses``; a "running" job older than twice the job timeout is dead."""
    from core.models import Job as CoreJob

    dead = Q(status='running', started__lt=timezone.now() - timedelta(seconds=2 * SCAN_JOB_TIMEOUT))
    return CoreJob.objects.filter(pk=job_id, status__in=statuses).exclude(dead).exists()


def _still_wanted(kind, prefix, settings):
    """Whether an automatic ``kind`` ('scan' or 'discover') run is still enabled for this prefix."""
    from .models import PrefixSchedule

    schedule = PrefixSchedule.objects.filter(prefix=prefix).first()
    if schedule is None:
        enabled = settings.auto_scan_enabled if kind == 'scan' else settings.auto_discover_enabled
    else:
        enabled = getattr(schedule, f'is_{kind}_enabled')(settings)
    if not enabled:
        return False
    explicit = schedule is not None and getattr(schedule, f'{kind}_mode') == 'custom_on'
    return explicit or _within_auto_schedule(prefix, settings)


def _discovery_allowed(prefix):
    """False if the prefix exceeds the discovery target limit (scheduling must not loop on it)."""
    from .utils import DiscoveryTargetLimitError, validate_discovery_target
    try:
        validate_discovery_target(prefix)
    except DiscoveryTargetLimitError:
        return False
    return True


def _label_job(job, name):
    """Update a job's display name in the DB so the NetBox job list is descriptive."""
    try:
        from core.models import Job as CoreJob
        CoreJob.objects.filter(pk=job.pk).update(name=name)
    except Exception as e:  # noqa: BLE001 - cosmetic only; must never break the job
        logger.debug(f'Could not label job: {type(e).__name__}')


def _schedule_next_scan(prefix, settings):
    """
    Compute and store next_scan_at for a prefix, then enqueue a scheduled job.
    Safe to call after any scan (manual or auto) so the countdown always resets.

    Uses SubnetScanResult.scan_job_id to track the scheduled job PK instead of
    instance=prefix (Prefix is not a JobsMixin model, so NetBox rejects instance-
    linked jobs for it).
    """
    from .models import PrefixSchedule, SubnetScanResult

    schedule = PrefixSchedule.objects.filter(prefix=prefix).first()
    if schedule:
        enabled = schedule.is_scan_enabled(settings)
        interval = schedule.get_effective_scan_interval(settings)
    else:
        enabled = settings.auto_scan_enabled
        interval = settings.auto_scan_interval
    if enabled and not (schedule and schedule.scan_mode == 'custom_on'):
        enabled = _within_auto_schedule(prefix, settings)

    ssr = SubnetScanResult.objects.filter(prefix=prefix).first()
    if ssr is None:
        if not (enabled and interval > 0):
            return
        ssr, _ = SubnetScanResult.objects.get_or_create(prefix=prefix)

    if enabled and interval > 0:
        next_at = timezone.now() + timedelta(minutes=interval)

        # Cancel the previously scheduled job if still pending/scheduled
        if ssr.scan_job_id:
            _cancel_tracked_job(PrefixScanJob, ssr.scan_job_id)

        job = PrefixScanJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
        _label_job(job, f'Prefix Scan: {prefix.prefix}')
        ssr.next_scan_at = next_at
        ssr.scan_job_id = job.pk
        ssr.save(update_fields=['next_scan_at', 'scan_job_id'])
        logger.debug(f'Scheduled next scan of {prefix.prefix} at {next_at}')
    else:
        # Auto-scan disabled — cancel existing job and clear timestamps
        if ssr.scan_job_id:
            _cancel_tracked_job(PrefixScanJob, ssr.scan_job_id)
        ssr.next_scan_at = None
        ssr.scan_job_id = None
        ssr.save(update_fields=['next_scan_at', 'scan_job_id'])


def _schedule_next_discover(prefix, settings):
    """
    Compute and store next_discover_at for a prefix, then enqueue a scheduled job.
    Uses SubnetScanResult.discover_job_id for deduplication (same reason as scan).
    """
    from .models import PrefixSchedule, SubnetScanResult

    schedule = PrefixSchedule.objects.filter(prefix=prefix).first()
    if schedule:
        enabled = schedule.is_discover_enabled(settings)
        interval = schedule.get_effective_discover_interval(settings)
    else:
        enabled = settings.auto_discover_enabled
        interval = settings.auto_discover_interval
    if enabled and not (schedule and schedule.discover_mode == 'custom_on'):
        enabled = _within_auto_schedule(prefix, settings)

    if enabled and interval > 0 and not _discovery_allowed(prefix):
        # Too large to enumerate: never schedule (would fail on every run). Treated like "disabled" below.
        logger.warning(f'Not scheduling discovery of {prefix.prefix}: exceeds the discovery target limit')
        enabled = False

    ssr = SubnetScanResult.objects.filter(prefix=prefix).first()
    if ssr is None:
        if not (enabled and interval > 0):
            return
        ssr, _ = SubnetScanResult.objects.get_or_create(prefix=prefix)

    if enabled and interval > 0:
        next_at = timezone.now() + timedelta(minutes=interval)

        if ssr.discover_job_id:
            _cancel_tracked_job(PrefixDiscoverJob, ssr.discover_job_id)

        job = PrefixDiscoverJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
        _label_job(job, f'Prefix Discover: {prefix.prefix}')
        ssr.next_discover_at = next_at
        ssr.discover_job_id = job.pk
        ssr.save(update_fields=['next_discover_at', 'discover_job_id'])
        logger.debug(f'Scheduled next discover of {prefix.prefix} at {next_at}')
    else:
        if ssr.discover_job_id:
            _cancel_tracked_job(PrefixDiscoverJob, ssr.discover_job_id)
        ssr.next_discover_at = None
        ssr.discover_job_id = None
        ssr.save(update_fields=['next_discover_at', 'discover_job_id'])


def _schedule_next_digest(settings):
    """
    Compute next_digest_at and enqueue an EmailDigestJob if email is enabled.
    Cancels any existing scheduled digest job if email is disabled.
    """
    with transaction.atomic():
        # Callers can hold an old snapshot (a long rescheduling or digest run): decide on the stored row, locked
        # against a concurrent save, so a stale job cannot clear the boundary of a fresh activation.
        current = type(settings).objects.select_for_update().get(pk=settings.pk)
        row = type(settings).objects.filter(pk=current.pk)

        if not current.email_notifications_enabled or current.email_digest_interval <= 0:
            # Queryset update (not instance.save) to avoid the post_save signal, which would recurse.
            row.update(next_digest_at=None)
            if not current.email_notifications_enabled:
                row.update(email_digest_since=None)  # the next activation starts a new boundary
            _cancel_scheduled_digest_jobs()
            return

        next_at = timezone.now() + timedelta(minutes=current.email_digest_interval)
        row.update(next_digest_at=next_at)
        # Not enqueue_once(): when called from a running digest job it would delete that job's own record.
        _cancel_scheduled_digest_jobs()
        EmailDigestJob.enqueue(schedule_at=next_at)
    logger.debug(f'Scheduled next email digest at {next_at}')


def _cancel_scheduled_digest_jobs():
    """Cancel any pending/scheduled EmailDigestJob entries."""
    try:
        with transaction.atomic():  # savepoint: a failed delete must not abort the caller's transaction
            EmailDigestJob.get_jobs().filter(
                status__in=['pending', 'scheduled']
            ).delete()
    except Exception as e:  # noqa: BLE001 - best-effort cleanup
        logger.debug(f'Could not cancel scheduled digest jobs: {type(e).__name__}')


def enqueue_reschedule():
    """Queue one rescheduling run; a run that has not started yet already covers the latest settings."""
    if not RescheduleJob.get_jobs().filter(status='pending').exists():
        RescheduleJob.enqueue(job_timeout=SCAN_JOB_TIMEOUT)


class RescheduleJob(JobRunner):
    """Apply changed PluginSettings to every prefix schedule, outside the web request."""

    class Meta:
        name = 'Reschedule Ping Jobs'

    def run(self, *args, **kwargs):
        from ipam.models import Prefix

        from .models import PrefixSchedule, SubnetScanResult
        from .utils import auto_schedule_filter

        settings = PluginSettings.load()
        schedules = {s.prefix_id: s for s in PrefixSchedule.objects.all()}
        count = 0
        queued = SubnetScanResult.objects.filter(Q(scan_job_id__isnull=False) | Q(discover_job_id__isnull=False))
        wanted = Prefix.objects.filter(auto_schedule_filter(settings) | Q(pk__in=queued.values('prefix_id')))
        for prefix in wanted.iterator(chunk_size=500):
            schedule = schedules.get(prefix.pk)
            # Prefixes with their own mode manage their own schedule
            if not schedule or schedule.scan_mode == 'follow_global':
                _schedule_next_scan(prefix, settings)
            if not schedule or schedule.discover_mode == 'follow_global':
                _schedule_next_discover(prefix, settings)
            count += 1
        _schedule_next_digest(settings)
        self.logger.info(f'Rescheduled {count} prefixes')


class PrefixScanJob(JobRunner):
    """Background job to ping all existing IPs in a prefix."""

    class Meta:
        name = 'Prefix Scan'

    def run(self, data=None, **kwargs):
        from ipam.models import Prefix

        from .models import SubnetScanResult
        from .utils import SSHError, scan_prefix

        data = data or {}
        prefix = Prefix.objects.filter(pk=data.get('prefix_id')).first()
        if prefix is None:
            _fail(self, f'Prefix {data.get("prefix_id")} no longer exists')
        _label_job(self.job, f'Prefix Scan: {prefix.prefix}')
        is_manual = bool(data.get('manual', False))

        # Deduplication guard: CoreJob.delete() removes the DB record but NOT the
        # Redis entry, so "cancelled" jobs keep running. If this job's PK no longer
        # matches the tracked scan_job_id it's a phantom — discard it immediately.
        if not is_manual:
            ssr_check = SubnetScanResult.objects.filter(prefix=prefix).only('scan_job_id').first()
            if ssr_check and ssr_check.scan_job_id and ssr_check.scan_job_id != self.job.pk:
                self.logger.info(
                    f'Discarding superseded scan of {prefix.prefix} '
                    f'(this={self.job.pk}, active={ssr_check.scan_job_id})'
                )
                return

        if not is_manual and not _still_wanted('scan', prefix, PluginSettings.load()):
            self.logger.info(f'Automatic scanning of {prefix.prefix} is no longer enabled')
            _schedule_next_scan(prefix, PluginSettings.load())  # cancels and clears the schedule
            return

        user = _current_user(self)
        try:
            ensure_user_may_run(user, prefix, 'scan')
        except PermissionDenied as e:
            _fail(self, str(e))

        settings = PluginSettings.load()
        try:
            jumphost, fallback = _resolve_jumphost(prefix, settings)
        except SSHError as e:
            _fail(self, f'Scan of {prefix.prefix} aborted: {e}')

        self.logger.info(f'Starting scan of prefix {prefix.prefix}')
        try:
            result = scan_prefix(
                prefix,
                dns_servers=settings.get_dns_servers(),
                perform_dns=settings.perform_dns_lookup,
                max_workers=settings.ping_concurrency,
                ping_timeout=settings.ping_timeout,
                ping_count=getattr(settings, 'ping_count', 2),
                dns_settings=settings,
                job_logger=self.logger,
                skip_reserved=settings.skip_reserved_ips,
                stale_check=not is_manual,
                user=user,
                jumphost=jumphost,
                fallback_to_local=fallback,
            )
        except SSHError as e:
            _fail(self, f'Scan of {prefix.prefix} aborted: {e}')
        skipped_str = f', {result["skipped"]} skipped' if result.get('skipped') else ''
        errors_str = f', {result["errors"]} errors' if result.get('errors') else ''
        self.logger.info(f'Scan complete: {result["up"]}/{result["total"]} hosts up{skipped_str}{errors_str}')

        # Schedule the next scan (resets countdown whether triggered manually or auto)
        _schedule_next_scan(prefix, PluginSettings.load())  # settings may have changed meanwhile


class PrefixDiscoverJob(JobRunner):
    """Background job to discover new IPs in a prefix."""

    class Meta:
        name = 'Prefix Discover'

    def run(self, data=None, **kwargs):
        from ipam.models import Prefix

        from .models import SubnetScanResult
        from .utils import DiscoveryTargetLimitError, SSHError, discover_prefix

        data = data or {}
        prefix = Prefix.objects.filter(pk=data.get('prefix_id')).first()
        if prefix is None:
            _fail(self, f'Prefix {data.get("prefix_id")} no longer exists')
        _label_job(self.job, f'Prefix Discover: {prefix.prefix}')
        is_manual = bool(data.get('manual', False))

        # Deduplication guard: same reason as PrefixScanJob. Skip for manual runs.
        ssr_check = SubnetScanResult.objects.filter(prefix=prefix).only('discover_job_id').first()
        if not is_manual and ssr_check and ssr_check.discover_job_id and ssr_check.discover_job_id != self.job.pk:
            self.logger.info(
                f'Discarding superseded discover of {prefix.prefix} '
                f'(this={self.job.pk}, active={ssr_check.discover_job_id})'
            )
            return

        if not is_manual and not _still_wanted('discover', prefix, PluginSettings.load()):
            self.logger.info(f'Automatic discovery of {prefix.prefix} is no longer enabled')
            _schedule_next_discover(prefix, PluginSettings.load())
            return

        user = _current_user(self)
        try:
            ensure_user_may_run(user, prefix, 'discover')
        except PermissionDenied as e:
            _fail(self, str(e))

        settings = PluginSettings.load()
        try:
            jumphost, fallback = _resolve_jumphost(prefix, settings)
        except SSHError as e:
            _fail(self, f'Discovery of {prefix.prefix} aborted: {e}')

        self.logger.info(f'Starting discovery of prefix {prefix.prefix}')
        try:
            result = discover_prefix(
                prefix,
                dns_servers=settings.get_dns_servers(),
                perform_dns=settings.perform_dns_lookup,
                max_workers=settings.ping_concurrency,
                ping_timeout=settings.ping_timeout,
                ping_count=getattr(settings, 'ping_count', 2),
                dns_settings=settings,
                job_logger=self.logger,
                jumphost=jumphost,
                fallback_to_local=fallback,
                user=user,
            )
        except DiscoveryTargetLimitError as e:
            # Clears any pending scheduled discovery for this prefix instead of re-enqueueing it forever.
            _schedule_next_discover(prefix, settings)
            _fail(self, str(e))
        except SSHError as e:
            _fail(self, f'Discovery of {prefix.prefix} aborted: {e}')
        errors_str = f' ({result["errors"]} errors)' if result.get('errors') else ''
        self.logger.info(
            f'Discovery complete: found {len(result["discovered"])} new IPs '
            f'out of {result["total_scanned"]} scanned{errors_str}'
        )

        # Schedule the next discovery
        _schedule_next_discover(prefix, PluginSettings.load())  # settings may have changed meanwhile


class SingleIPPingJob(JobRunner):
    """
    Background job to ping a single IP address.

    Enqueue with ``SingleIPPingJob.enqueue(data={'ip_address_id': ip_obj.pk}, user=request.user)``. The work is done by
    :func:`netbox_ping.utils.execute_single_ping`, which shares its persistence logic with prefix scans.
    """

    class Meta:
        name = 'Single IP Ping'

    def run(self, *args, **kwargs):
        from ipam.models import IPAddress

        from .utils import SSHError, execute_single_ping

        ip_id = (kwargs.get('data') or {}).get('ip_address_id')
        ip_obj = IPAddress.objects.filter(pk=ip_id).first() if ip_id else None
        if ip_obj is None:
            _fail(self, 'IP address no longer exists')

        user = _current_user(self)
        settings = PluginSettings.load()
        self.logger.info(f'Pinging {ip_obj.address.ip}')
        try:
            result = execute_single_ping(ip_obj, settings, job_logger=self.logger, user=user)
        except PermissionDenied as e:
            _fail(self, str(e))
        except SSHError as e:
            _fail(self, f'Ping of {ip_obj.address.ip} aborted: {e}')

        if result['outcome'].is_failure:
            _fail(self, f'Could not check {result["ip"]} ({result["outcome"]}): {result["error"]}')
        status = 'up' if result['is_reachable'] else 'down'
        rtt = f' ({result["response_time_ms"]} ms)' if result['response_time_ms'] is not None else ''
        self.logger.info(f'{result["ip"]} is {status}{rtt}')


@system_job(interval=1440)
class ScheduleRecoveryJob(JobRunner):
    """
    Runs daily. Lightweight recovery job that re-enqueues any scheduled
    scans/discoveries that were lost (e.g. Redis restart without persistence).
    Also bootstraps scheduling for newly enabled prefixes.

    Under normal operation this does very little — the real scheduling is
    driven by PrefixScanJob/PrefixDiscoverJob self-rescheduling at the end
    of each run, and by Django signals when settings change.
    On every netbox-rq startup, enqueue_once already runs recovery for free.
    """

    class Meta:
        name = 'Schedule Recovery'

    def run(self, *args, **kwargs):
        from ipam.models import Prefix

        from .models import PrefixSchedule, SubnetScanResult

        settings = PluginSettings.load()
        now = timezone.now()

        prefix_schedules = {
            ps.prefix_id: ps
            for ps in PrefixSchedule.objects.all()
        }
        scan_results = {
            sr.prefix_id: sr
            for sr in SubnetScanResult.objects.all()
        }

        from .utils import auto_schedule_filter

        explicit = PrefixSchedule.objects.filter(Q(scan_mode='custom_on') | Q(discover_mode='custom_on'))
        prefixes = list(Prefix.objects.filter(auto_schedule_filter(settings) | Q(pk__in=explicit.values('prefix_id'))))

        recovered_scan = 0
        recovered_discover = 0
        bootstrapped_scan = 0
        bootstrapped_discover = 0

        for prefix in prefixes:
            schedule = prefix_schedules.get(prefix.pk)
            ssr = scan_results.get(prefix.pk)

            # --- Effective settings for this prefix ---
            if schedule:
                scan_enabled = schedule.is_scan_enabled(settings)
                scan_interval = schedule.get_effective_scan_interval(settings)
                discover_enabled = schedule.is_discover_enabled(settings)
                discover_interval = schedule.get_effective_discover_interval(settings)
            else:
                scan_enabled = settings.auto_scan_enabled
                scan_interval = settings.auto_scan_interval
                discover_enabled = settings.auto_discover_enabled
                discover_interval = settings.auto_discover_interval
            # Never bootstrap/recover discovery of prefixes beyond the discovery target limit
            if discover_enabled and not _discovery_allowed(prefix):
                discover_enabled = False

            # --- Helpers: check active jobs via stored PK (Prefix is not a
            #     JobsMixin model, so instance-linked jobs are not supported) ---
            def _has_active_scan(statuses):
                if ssr and ssr.scan_job_id:  # noqa: B023 - called within the same iteration
                    return _job_is_active(ssr.scan_job_id, statuses)  # noqa: B023 - called within the same iteration
                return False

            def _has_active_discover(statuses):
                if ssr and ssr.discover_job_id:  # noqa: B023 - called within the same iteration
                    return _job_is_active(ssr.discover_job_id, statuses)  # noqa: B023 - called within the same iteration
                return False

            # --- Scan recovery / bootstrap ---
            if scan_enabled and scan_interval > 0:
                if ssr and ssr.next_scan_at:
                    if ssr.next_scan_at <= now:
                        # Overdue — re-enqueue if no active job.
                        # Stagger jobs 30 s apart so all overdue prefixes don't
                        # fire simultaneously and perpetuate the thundering herd.
                        if not _has_active_scan(['pending', 'scheduled', 'running']):
                            run_at = now + timedelta(seconds=recovered_scan * 30)
                            job = PrefixScanJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=run_at)
                            _label_job(job, f'Prefix Scan: {prefix.prefix}')
                            ssr.scan_job_id = job.pk
                            ssr.next_scan_at = run_at  # must update so next restart sees a future ts
                            ssr.save(update_fields=['scan_job_id', 'next_scan_at'])
                            recovered_scan += 1
                    else:
                        # Future — re-enqueue if job was lost (e.g. Redis wipe)
                        if not _has_active_scan(['pending', 'scheduled']):
                            job = PrefixScanJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=ssr.next_scan_at)
                            _label_job(job, f'Prefix Scan: {prefix.prefix}')
                            ssr.scan_job_id = job.pk
                            ssr.save(update_fields=['scan_job_id'])
                            recovered_scan += 1
                else:
                    # No next_scan_at yet — bootstrap for newly enabled prefixes
                    if not _has_active_scan(['pending', 'scheduled', 'running']):
                        next_at = now + timedelta(minutes=scan_interval)
                        if ssr:
                            ssr.next_scan_at = next_at
                            job = PrefixScanJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
                            _label_job(job, f'Prefix Scan: {prefix.prefix}')
                            ssr.scan_job_id = job.pk
                            ssr.save(update_fields=['next_scan_at', 'scan_job_id'])
                        else:
                            job = PrefixScanJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
                            _label_job(job, f'Prefix Scan: {prefix.prefix}')
                            ssr = SubnetScanResult.objects.create(
                                prefix=prefix, next_scan_at=next_at, scan_job_id=job.pk
                            )
                            scan_results[prefix.pk] = ssr
                        bootstrapped_scan += 1

            # --- Discover recovery / bootstrap ---
            if discover_enabled and discover_interval > 0:
                if ssr and ssr.next_discover_at:
                    if ssr.next_discover_at <= now:
                        if not _has_active_discover(['pending', 'scheduled', 'running']):
                            run_at = now + timedelta(seconds=recovered_discover * 30)
                            job = PrefixDiscoverJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=run_at)
                            _label_job(job, f'Prefix Discover: {prefix.prefix}')
                            ssr.discover_job_id = job.pk
                            ssr.next_discover_at = run_at  # update so next restart sees a future ts
                            ssr.save(update_fields=['discover_job_id', 'next_discover_at'])
                            recovered_discover += 1
                    else:
                        if not _has_active_discover(['pending', 'scheduled']):
                            job = PrefixDiscoverJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=ssr.next_discover_at
                            )
                            _label_job(job, f'Prefix Discover: {prefix.prefix}')
                            ssr.discover_job_id = job.pk
                            ssr.save(update_fields=['discover_job_id'])
                            recovered_discover += 1
                else:
                    if not _has_active_discover(['pending', 'scheduled', 'running']):
                        next_at = now + timedelta(minutes=discover_interval)
                        if ssr:
                            ssr.next_discover_at = next_at
                            job = PrefixDiscoverJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
                            _label_job(job, f'Prefix Discover: {prefix.prefix}')
                            ssr.discover_job_id = job.pk
                            ssr.save(update_fields=['next_discover_at', 'discover_job_id'])
                        else:
                            ssr = SubnetScanResult.objects.get_or_create(prefix=prefix)[0]
                            ssr.next_discover_at = next_at
                            job = PrefixDiscoverJob.enqueue(data={'prefix_id': prefix.pk}, job_timeout=SCAN_JOB_TIMEOUT, schedule_at=next_at)
                            _label_job(job, f'Prefix Discover: {prefix.prefix}')
                            ssr.discover_job_id = job.pk
                            ssr.save(update_fields=['next_discover_at', 'discover_job_id'])
                            scan_results[prefix.pk] = ssr
                        bootstrapped_discover += 1

        # --- Email digest recovery ---
        if settings.email_notifications_enabled and settings.email_digest_interval > 0 and settings.next_digest_at:
            has_active = EmailDigestJob.get_jobs().filter(
                status__in=['pending', 'scheduled']
            ).exists()
            if not has_active:
                run_at = max(now, settings.next_digest_at)
                EmailDigestJob.enqueue_once(schedule_at=run_at)

        if _retention_allowed():
            self._housekeeping(settings, now)

        total_recovered = recovered_scan + recovered_discover
        total_bootstrapped = bootstrapped_scan + bootstrapped_discover
        if total_recovered or total_bootstrapped:
            msg = (
                f'Recovered {recovered_scan} scan / {recovered_discover} discover job(s); '
                f'bootstrapped {bootstrapped_scan} scan / {bootstrapped_discover} discover job(s)'
            )
            self.logger.info(msg)

        self.logger.debug('Schedule recovery done')

    def _housekeeping(self, settings, now):
        """Apply retention: trim ping history, prune old scan events, expire "New" badges."""
        from .models import PingHistory
        max_records = settings.ping_history_max_records
        if max_records > 0:
            total = PingHistory.objects.count()
            if total > max_records:
                to_delete = total - max_records
                self.logger.info(f'Trimming {to_delete} old history records')
                from django.db import connection
                with connection.cursor() as cursor:
                    cursor.execute("""
                        DELETE FROM netbox_ping_pinghistory
                        WHERE id NOT IN (
                            SELECT id FROM netbox_ping_pinghistory
                            ORDER BY checked_at DESC
                            LIMIT %s
                        )
                    """, [max_records])
                    deleted = cursor.rowcount
                self.logger.info(f'Trimmed {deleted} history records')

        from .models import PingResult as PingResultModel
        from .models import ScanEvent
        cutoff = now - timedelta(days=7)
        pruned = ScanEvent.objects.filter(created_at__lt=cutoff).delete()[0]
        if pruned:
            self.logger.info(f'Pruned {pruned} old scan event(s)')

        new_days = settings.new_ip_days_threshold
        if new_days > 0:
            expiry_cutoff = now - timedelta(days=new_days)
            expired_new = PingResultModel.objects.filter(
                is_new=True, discovered_at__lt=expiry_cutoff,
            ).update(is_new=False)
            if expired_new:
                self.logger.info(f'Expired "New" badge on {expired_new} IP(s)')
        elif new_days == 0:
            cleared = PingResultModel.objects.filter(is_new=True).update(is_new=False)
            if cleared:
                self.logger.info(f'Cleared {cleared} "New" badge(s) (feature disabled)')


class EmailDigestJob(JobRunner):
    """
    Sends a summary email digest. Self-schedules the next run on completion.
    Only exists in the job list when email notifications are enabled.
    """

    class Meta:
        name = 'Email Digest'

    def run(self, *args, **kwargs):
        from .digest import BUSY, DISABLED, EMPTY, SENT, deliver_digest

        settings = PluginSettings.load()

        # Gates: notifications enabled, recipients configured, interval set
        if not settings.email_notifications_enabled:
            return
        recipients = [r.strip() for r in settings.email_recipients.split(',') if r.strip()]
        if not recipients or settings.email_digest_interval <= 0:
            return

        try:
            from django.conf import settings as django_settings
            from_email = (
                getattr(django_settings, 'SERVER_EMAIL', None)
                or getattr(django_settings, 'DEFAULT_FROM_EMAIL', 'netbox@localhost')
            )
            result = deliver_digest(recipients, from_email, send_empty=not settings.email_on_change_only)
            if result.status == SENT:
                self.logger.info(
                    f'Digest email sent to {len(recipients)} recipient(s) ({result.events} events)'
                )
                self._prune_sent_events()
            elif result.status == DISABLED:
                self.logger.debug('Notifications were switched off before delivery')
            elif result.status == BUSY:
                self.logger.info('Another digest delivery is in progress')
            elif result.status == EMPTY:
                self.logger.debug('Nothing to report')
        except Exception as e:  # noqa: BLE001 - any mail backend error must still reschedule
            self.logger.error(f'Failed to send digest email: {e}')
        finally:
            # Always schedule the next digest (even on failure) so it doesn't stall
            _schedule_next_digest(PluginSettings.load())

    def _prune_sent_events(self):
        """Retention of delivered events (opt-in, like the rest of housekeeping)."""
        from .models import ScanEvent

        if _retention_allowed():
            cutoff = timezone.now() - timedelta(days=7)
            pruned = ScanEvent.objects.filter(digest_sent=True, created_at__lt=cutoff).delete()[0]
            if pruned:
                self.logger.info(f'Pruned {pruned} old sent event(s)')
