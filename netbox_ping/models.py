from datetime import UTC, datetime, timedelta

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _, pgettext_lazy
from netbox.models import NetBoxModel

from .runtime import HARD_MAX_DISCOVERY_TARGETS, MAX_SSH_SESSIONS_OVERRIDE


INTERVAL_CHOICES = [
    (0, pgettext_lazy('schedule interval', 'Disabled')),
    (5, _('Every 5 minutes')),
    (15, _('Every 15 minutes')),
    (30, _('Every 30 minutes')),
    (60, _('Hourly')),
    (360, _('Every 6 hours')),
    (720, _('Every 12 hours')),
    (1440, _('Daily')),
    (10080, _('Weekly')),
]

DIGEST_INTERVAL_CHOICES = [
    (0, pgettext_lazy('schedule interval', 'Disabled')),
    (60, _('Hourly')),
    (360, _('Every 6 hours')),
    (720, _('Every 12 hours')),
    (1440, _('Daily')),
    (10080, _('Weekly')),
]

SCAN_EVENT_TYPE_CHOICES = [
    ('ip_went_down', _('IP Went Down')),
    ('ip_came_up', _('IP Came Up')),
    ('ip_discovered', _('IP Discovered')),
    ('dns_changed', _('DNS Changed')),
    ('ip_went_stale', _('IP Went Stale')),
    ('ip_removed_stale', _('Stale IP Removed')),
]

STALE_MODE_CHOICES = [
    ('follow_global', _('Follow Global')),
    ('exclude', _('Exclude')),
]


class PingResult(NetBoxModel):
    """Stores per-IP ping result. One record per IPAddress."""

    ip_address = models.OneToOneField(
        to='ipam.IPAddress',
        on_delete=models.CASCADE,
        related_name='ping_result',
    )
    is_reachable = models.BooleanField(
        default=False,
        verbose_name=_('Reachable'),
    )
    is_skipped = models.BooleanField(
        default=False,
        verbose_name=_('Skipped'),
        help_text=_('IP was skipped during scan (e.g. reserved status)'),
    )
    last_seen = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Last Seen'),
        help_text=_('Last time this IP responded to ping'),
    )
    response_time_ms = models.FloatField(
        blank=True,
        null=True,
        verbose_name=_('RTT (ms)'),
    )
    dns_name = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name=_('DNS Name'),
    )
    last_checked = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Last Checked'),
    )
    consecutive_down_count = models.IntegerField(
        default=0,
        verbose_name=_('Consecutive Down Count'),
        help_text=_('Number of consecutive scans where this IP was unreachable'),
    )
    is_stale = models.BooleanField(
        default=False,
        verbose_name=pgettext_lazy('ping status', 'Stale'),
        help_text=_('IP has been unreachable beyond the configured stale threshold'),
    )
    is_new = models.BooleanField(
        default=False,
        verbose_name=_('New'),
        help_text=_('IP was recently auto-discovered'),
    )
    discovered_at = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Discovered At'),
        help_text=_('When this IP was first auto-discovered'),
    )
    uptime_reset_at = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Uptime Reset At'),
        help_text=_(
            'When uptime statistics were last reset. Ping history '
            'before this timestamp is preserved but excluded from '
            'uptime calculations. Used when an IP is reassigned.'
        ),
    )

    class Meta:
        ordering = ['-last_checked']
        verbose_name = _('Ping Result')
        verbose_name_plural = _('Ping Results')

    def __str__(self):
        if self.is_skipped:
            status = 'Skipped'
        elif self.is_stale:
            status = 'Stale'
        elif self.is_reachable:
            status = 'Up'
        else:
            status = 'Down'
        if self.is_new:
            status += ' (New)'
        return f'{self.ip_address} — {status}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_ping:pingresult', args=[self.pk])

    def get_status_color(self):
        if self.is_skipped:
            return 'warning'
        if self.is_stale:
            return 'warning'
        return 'success' if self.is_reachable else 'danger'

    def uptime_percentage(self, hours=None):
        """Calculate uptime % over the given window (hours) from PingHistory.

        If hours is None, counts all-time (since uptime_reset_at or since
        the first PingHistory record).

        The uptime_reset_at timestamp acts as a floor — history before it
        is preserved (audit trail) but excluded from calculations. This
        lets operators "reset" an IP's SLA without losing history.

        Returns a dict: {'percentage': float, 'up': int, 'total': int} or
        None if no history exists in the effective window.
        """
        start = timezone.now() - timedelta(hours=hours) if hours else None

        # Floor start at uptime_reset_at if set (and later than start)
        if self.uptime_reset_at and (start is None or self.uptime_reset_at > start):
            start = self.uptime_reset_at

        records = PingHistory.objects.filter(ip_address=self.ip_address)
        if start is not None:
            records = records.filter(checked_at__gte=start)

        total = records.count()
        if total == 0:
            return None
        up = records.filter(is_reachable=True).count()
        return {
            'percentage': round(up / total * 100, 2),
            'up': up,
            'total': total,
        }

    @property
    def uptime_24h(self):
        """Uptime percentage over last 24 hours (None if no data)."""
        stats = self.uptime_percentage(hours=24)
        return stats['percentage'] if stats else None

    @property
    def uptime_7d(self):
        """Uptime percentage over last 7 days (None if no data)."""
        stats = self.uptime_percentage(hours=24 * 7)
        return stats['percentage'] if stats else None

    @property
    def uptime_30d(self):
        """Uptime percentage over last 30 days (None if no data)."""
        stats = self.uptime_percentage(hours=24 * 30)
        return stats['percentage'] if stats else None

    @property
    def uptime_all_time(self):
        """Uptime percentage since monitoring began (or last reset).

        Counts all PingHistory records since uptime_reset_at (or since
        the first record if never reset). None if no records exist.
        """
        stats = self.uptime_percentage(hours=None)
        return stats['percentage'] if stats else None

    @property
    def last_reset(self):
        """Return the most recent UptimeReset record, if any."""
        return self.ip_address.uptime_resets.order_by('-reset_at').first()

    def uptime_color(self, percentage):
        """Return a bootstrap color class for an uptime percentage.

        Thresholds are configurable in PluginSettings (#28). Defaults
        match the original hard-coded tiers for backwards compatibility.
        """
        if percentage is None:
            return 'secondary'
        # Read thresholds from PluginSettings; fall back to defaults if
        # the singleton hasn't been created yet (e.g. fresh install).
        try:
            cfg = PluginSettings.load()
            excellent = cfg.sla_excellent_threshold
            good = cfg.sla_good_threshold
            warning = cfg.sla_warning_threshold
        except Exception:
            excellent, good, warning = 99.9, 99.0, 95.0
        if percentage >= excellent:
            return 'success'
        if percentage >= good:
            return 'info'
        if percentage >= warning:
            return 'warning'
        return 'danger'


class SubnetScanResult(NetBoxModel):
    """Stores per-prefix scan summary."""

    prefix = models.OneToOneField(
        to='ipam.Prefix',
        on_delete=models.CASCADE,
        related_name='scan_result',
    )
    total_hosts = models.IntegerField(default=0)
    hosts_up = models.IntegerField(default=0)
    hosts_down = models.IntegerField(default=0)
    hosts_skipped = models.IntegerField(default=0)
    hosts_stale = models.IntegerField(default=0)
    hosts_new = models.IntegerField(default=0)
    last_scanned = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Last Scanned'),
    )
    last_discovered = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Last Discovered'),
    )
    next_scan_at = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Next Scan At'),
        help_text=_('When this prefix is next scheduled to be auto-scanned'),
    )
    next_discover_at = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Next Discover At'),
        help_text=_('When this prefix is next scheduled to be auto-discovered'),
    )
    scan_job_id = models.IntegerField(
        blank=True,
        null=True,
        verbose_name=_('Scan Job ID'),
        help_text=_('PK of the currently scheduled PrefixScanJob (used for deduplication)'),
    )
    discover_job_id = models.IntegerField(
        blank=True,
        null=True,
        verbose_name=_('Discover Job ID'),
        help_text=_('PK of the currently scheduled PrefixDiscoverJob (used for deduplication)'),
    )

    class Meta:
        ordering = ['-last_scanned']
        verbose_name = _('Subnet Scan Result')
        verbose_name_plural = _('Subnet Scan Results')

    def __str__(self):
        return f'{self.prefix} — {self.hosts_up}/{self.total_hosts} up'

    def get_absolute_url(self):
        return reverse('plugins:netbox_ping:subnetscanresult', args=[self.pk])

    @property
    def utilization(self):
        if self.total_hosts == 0:
            return 0
        return round(self.hosts_up / self.total_hosts * 100, 1)


class PingHistory(NetBoxModel):
    """Stores historical ping records for each IP address."""

    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.CASCADE,
        related_name='ping_history',
    )
    is_reachable = models.BooleanField()
    response_time_ms = models.FloatField(blank=True, null=True)
    dns_name = models.CharField(max_length=255, blank=True, default='')
    checked_at = models.DateTimeField()

    class Meta:
        ordering = ['-checked_at']
        verbose_name = _('Ping History')
        verbose_name_plural = _('Ping History')
        indexes = [
            models.Index(fields=['ip_address', '-checked_at']),
        ]

    def __str__(self):
        status = 'Up' if self.is_reachable else 'Down'
        return f'{self.ip_address} — {status} @ {self.checked_at}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_ping:pinghistory', args=[self.pk])

    def get_status_color(self):
        return 'success' if self.is_reachable else 'danger'


class DnsHistory(models.Model):
    """Audit log for DNS name changes synced to IPAddress."""

    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.CASCADE,
        related_name='dns_history',
    )
    old_dns_name = models.CharField(max_length=255, blank=True, default='')
    new_dns_name = models.CharField(max_length=255, blank=True, default='')
    changed_at = models.DateTimeField()

    class Meta:
        ordering = ['-changed_at']
        verbose_name = _('DNS History')
        verbose_name_plural = _('DNS History')
        indexes = [
            models.Index(fields=['ip_address', '-changed_at']),
        ]

    def __str__(self):
        return f'{self.ip_address} — "{self.old_dns_name}" → "{self.new_dns_name}"'


class UptimeReset(models.Model):
    """Audit log for uptime counter resets.

    Records who reset uptime statistics, when, and why. Captures the
    uptime values at the moment of reset so auditors can see the
    "before" state without replaying history. PingHistory records are
    NEVER deleted on reset — this table exists purely to document and
    justify each reset event.
    """

    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.CASCADE,
        related_name='uptime_resets',
    )
    reset_by = models.ForeignKey(
        to='users.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='netbox_ping_uptime_resets',
        verbose_name=_('Reset By'),
    )
    reset_at = models.DateTimeField(auto_now_add=True, verbose_name=_('Reset At'))
    reason = models.TextField(
        verbose_name=_('Reason'),
        help_text=_('Required — explains why the reset was performed (audit trail)'),
    )
    previous_reset_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name=_('Previous Reset'),
        help_text=_('The uptime_reset_at value that was replaced (may be null)'),
    )
    ping_count_at_reset = models.IntegerField(
        default=0,
        verbose_name=_('Ping Count At Reset'),
        help_text=_('Number of PingHistory records for this IP at reset time'),
    )
    uptime_24h_at_reset = models.FloatField(null=True, blank=True)
    uptime_7d_at_reset = models.FloatField(null=True, blank=True)
    uptime_30d_at_reset = models.FloatField(null=True, blank=True)
    uptime_all_time_at_reset = models.FloatField(null=True, blank=True)

    class Meta:
        ordering = ['-reset_at']
        verbose_name = _('Uptime Reset')
        verbose_name_plural = _('Uptime Resets')
        indexes = [
            models.Index(fields=['ip_address', '-reset_at']),
        ]

    def __str__(self):
        user = self.reset_by.username if self.reset_by else 'unknown'
        return f'{self.ip_address} reset by {user} at {self.reset_at}'


class ScanEvent(models.Model):
    """Lightweight event accumulator for email digest notifications."""

    event_type = models.CharField(
        max_length=20,
        choices=SCAN_EVENT_TYPE_CHOICES,
    )
    prefix = models.ForeignKey(
        to='ipam.Prefix',
        on_delete=models.CASCADE,
        related_name='+',
        blank=True,
        null=True,
    )
    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.CASCADE,
        related_name='+',
        blank=True,
        null=True,
    )
    detail = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    digest_sent = models.BooleanField(default=False)

    class Meta:
        ordering = ['-created_at']
        verbose_name = _('Scan Event')
        verbose_name_plural = _('Scan Events')
        indexes = [
            models.Index(fields=['digest_sent', '-created_at']),
        ]

    def __str__(self):
        return f'{self.get_event_type_display()} — {self.ip_address or self.prefix}'


class SSHJumpHost(models.Model):
    """SSH jumphost for routing pings through an SSH tunnel."""

    name = models.CharField(max_length=100, unique=True)
    host = models.CharField(max_length=255)
    port = models.IntegerField(default=22)
    username = models.CharField(max_length=64)
    key_file = models.CharField(
        max_length=512,
        help_text=_('Absolute path to private key on the NetBox host'),
    )
    known_hosts_file = models.CharField(
        max_length=512,
        blank=True,
        help_text=_('Leave blank to skip host key checking'),
    )
    description = models.TextField(blank=True)

    def __str__(self):
        return self.name

    class Meta:
        ordering = ['name']


# Boundary used when an administrator explicitly asks for the unsent history to be delivered.
DIGEST_BACKLOG_SINCE = datetime(1970, 1, 1, tzinfo=UTC)


class PluginSettings(models.Model):
    """Singleton model for plugin DNS configuration."""

    dns_server1 = models.CharField(
        max_length=255, blank=True, default='',
        verbose_name=_('Primary DNS Server'),
    )
    dns_server2 = models.CharField(
        max_length=255, blank=True, default='',
        verbose_name=_('Secondary DNS Server'),
    )
    dns_server3 = models.CharField(
        max_length=255, blank=True, default='',
        verbose_name=_('Tertiary DNS Server'),
    )
    perform_dns_lookup = models.BooleanField(
        default=True,
        verbose_name=_('Perform DNS Lookups'),
    )

    # ── Auto-Scan scheduling ──
    auto_scan_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable Auto-Scan'),
        help_text=_('Automatically ping existing IPs in prefixes on a schedule'),
    )
    auto_scan_interval = models.IntegerField(
        default=60,
        choices=INTERVAL_CHOICES,
        verbose_name=_('Auto-Scan Interval'),
    )
    auto_discover_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable Auto-Discover'),
        help_text=_('Automatically discover new IPs in prefixes on a schedule'),
    )
    auto_discover_interval = models.IntegerField(
        default=1440,
        choices=INTERVAL_CHOICES,
        verbose_name=_('Auto-Discover Interval'),
    )
    max_prefix_size = models.IntegerField(
        default=24,
        verbose_name=_('Minimum Prefix Length'),
        help_text=_('Only auto-scan prefixes with this length or longer (e.g. 24 = /24 and smaller subnets)'),
    )
    ping_history_max_records = models.IntegerField(
        default=50000,
        verbose_name=_('Max Ping History Records'),
        help_text=_('Maximum number of ping history records to keep (0 = unlimited)'),
    )
    ping_concurrency = models.IntegerField(
        default=100,
        verbose_name=_('Concurrent Pings'),
        help_text=_('Number of simultaneous ping threads per scan job (increase if you raised LimitNOFILE for netbox-rq)'),
    )
    ping_timeout = models.FloatField(
        default=1.0,
        verbose_name=_('Ping Timeout (seconds)'),
        help_text=_('How long to wait for a ping response before marking as down (e.g. 0.5 for LAN, 1.0 for WAN)'),
    )
    ping_count = models.PositiveSmallIntegerField(
        default=2,
        verbose_name=_('Ping Count'),
        help_text=_('Number of ICMP packets per host. Higher values reduce false "down" results on busy networks (default: 2)'),
    )
    skip_reserved_ips = models.BooleanField(
        default=False,
        verbose_name=_('Skip Reserved IPs'),
        help_text=_('Skip pinging IPs with "reserved" status during scans (they will show as Skipped)'),
    )

    # ── DNS Sync to NetBox ──
    dns_sync_to_netbox = models.BooleanField(
        default=False,
        verbose_name=_('Sync DNS to NetBox'),
        help_text=_('Write resolved DNS names back to the built-in IPAddress dns_name field'),
    )
    dns_clear_on_missing = models.BooleanField(
        default=False,
        verbose_name=_('Clear DNS on Missing'),
        help_text=_('Clear IPAddress dns_name when reverse DNS returns empty'),
    )
    dns_preserve_if_alive = models.BooleanField(
        default=True,
        verbose_name=_('Preserve DNS if Alive'),
        help_text=_('Keep existing DNS name if host is alive but DNS lookup fails (overrides clear)'),
    )

    # ── Email Notifications ──
    email_notifications_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable Email Notifications'),
        help_text=_('Send periodic digest emails summarizing scan results and changes'),
    )
    email_recipients = models.TextField(
        blank=True,
        default='',
        verbose_name=_('Email Recipients'),
        help_text=_('Comma-separated email addresses to receive digest reports'),
    )
    email_digest_interval = models.IntegerField(
        default=1440,
        choices=DIGEST_INTERVAL_CHOICES,
        verbose_name=_('Digest Interval'),
        help_text=_('How often to send digest emails (0 = disabled)'),
    )
    email_include_details = models.BooleanField(
        default=True,
        verbose_name=_('Include Details'),
        help_text=_('Include per-IP change tables in digest emails'),
    )
    email_utilization_threshold = models.IntegerField(
        default=90,
        verbose_name=_('Utilization Alert Threshold (%)'),
        help_text=_('Include prefixes at or above this utilization in digests (0 = disabled)'),
    )
    email_on_change_only = models.BooleanField(
        default=True,
        verbose_name=_('Send on Change Only'),
        help_text=_('Skip sending digest if there are no events or high-utilization alerts'),
    )
    email_last_digest_sent = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Last Digest Sent'),
    )
    next_digest_at = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name=_('Next Digest At'),
        help_text=_('When the next email digest is scheduled to be sent'),
    )
    # Digests only include events created since this moment; set when notifications are switched on.
    email_digest_since = models.DateTimeField(
        blank=True,
        editable=False,
        null=True,
        verbose_name=_('Digest Events Since'),
    )

    # ── Stale IP Detection ──
    stale_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable Stale Tagging'),
        help_text=_('Mark IPs as stale when they have been unreachable beyond the configured thresholds'),
    )
    stale_scans_threshold = models.IntegerField(
        default=0,
        verbose_name=_('Scans Threshold'),
        help_text=_('Tag IP as stale after this many consecutive failed scans (0 = ignore scan count)'),
    )
    stale_days_threshold = models.IntegerField(
        default=0,
        verbose_name=_('Days Threshold'),
        help_text=_('Tag IP as stale after this many days since last seen online (0 = ignore days)'),
    )
    stale_remove_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable Auto-Remove'),
        help_text=_('Automatically delete IPs from NetBox when they have been offline beyond the remove threshold'),
    )
    stale_remove_days = models.IntegerField(
        default=30,
        verbose_name=_('Remove After Days'),
        help_text=_('Delete IP from NetBox after this many days since last seen online'),
    )

    # ── SSH Jumphost ──
    ssh_jumphost_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable SSH Jumphost'),
        help_text=_('Route pings through an SSH jumphost instead of pinging directly'),
    )
    default_jumphost = models.ForeignKey(
        'SSHJumpHost',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='+',
        verbose_name=_('Default Jumphost'),
    )
    ssh_fallback_to_local = models.BooleanField(
        default=True,
        verbose_name=_('Fallback to Local'),
        help_text=_('Fall back to local ping if SSH connection fails'),
    )

    # ── New IP Badge ──
    new_ip_days_threshold = models.PositiveIntegerField(
        default=7,
        verbose_name=_('New IP Badge Duration (days)'),
        help_text=_('Show "New" badge on auto-discovered IPs for this many days (0 = disabled)'),
    )

    # ── SLA / Uptime Thresholds (#28) ──
    # Uptime percentage at which an IP is shown in each color.
    # Defaults match the original hard-coded tiers: 99.9 / 99.0 / 95.0
    sla_excellent_threshold = models.FloatField(
        default=99.9,
        verbose_name=_('SLA Excellent Threshold (%)'),
        help_text=_('Uptime % at or above this value is shown as green (default: 99.9)'),
    )
    sla_good_threshold = models.FloatField(
        default=99.0,
        verbose_name=_('SLA Good Threshold (%)'),
        help_text=_('Uptime % at or above this value (but below excellent) is shown as blue (default: 99.0)'),
    )
    sla_warning_threshold = models.FloatField(
        default=95.0,
        verbose_name=_('SLA Warning Threshold (%)'),
        help_text=_('Uptime % at or above this value (but below good) is shown as yellow; below this is red (default: 95.0)'),
    )

    # ── Discover behavior (#30) ──
    discover_inherit_vrf_from_prefix = models.BooleanField(
        default=True,
        verbose_name=_('Inherit VRF from Prefix on Discover'),
        help_text=_(
            'When discovering IPs in a prefix that belongs to a VRF, '
            'create the new IPAddress objects in that same VRF instead '
            'of the global table. Prevents IP duplicates across VRFs.'
        ),
    )

    # ── Overrides of PLUGINS_CONFIG (NULL = inherit, see runtime.py) ──
    max_discovery_targets = models.PositiveIntegerField(
        blank=True,
        null=True,
        validators=[MinValueValidator(1), MaxValueValidator(HARD_MAX_DISCOVERY_TARGETS)],
        verbose_name=_('Maximum discovery targets'),
    )
    ssh_max_sessions = models.PositiveSmallIntegerField(
        blank=True,
        null=True,
        validators=[MinValueValidator(1), MaxValueValidator(MAX_SSH_SESSIONS_OVERRIDE)],
        verbose_name=_('Maximum SSH sessions'),
    )
    housekeeping_enabled = models.BooleanField(
        blank=True,
        null=True,
        verbose_name=_('Enable housekeeping'),
    )

    class Meta:
        verbose_name = _('Plugin Settings')
        verbose_name_plural = _('Plugin Settings')

    def __str__(self):
        return 'NetBox Ping NG Settings'

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        if update_fields is not None and 'email_notifications_enabled' not in update_fields:
            return super().save(*args, **kwargs)
        with transaction.atomic():
            stored = type(self).objects.select_for_update().filter(pk=self.pk).values(
                'email_notifications_enabled', 'email_digest_since',
            ).first()
            if not self.email_notifications_enabled:
                since = None
            elif getattr(self, 'include_backlog', False):
                since = DIGEST_BACKLOG_SINCE
            elif stored and stored['email_notifications_enabled'] and stored['email_digest_since']:
                since = stored['email_digest_since']  # still on: a stale instance must not move the boundary
            else:
                since = timezone.now()
            self.email_digest_since = since
            if update_fields is not None:
                kwargs['update_fields'] = {*update_fields, 'email_digest_since'}
            return super().save(*args, **kwargs)

    @classmethod
    def load(cls):
        obj, _created = cls.objects.get_or_create(pk=1)
        return obj

    def get_dns_servers(self):
        return [s for s in [self.dns_server1, self.dns_server2, self.dns_server3] if s]


PING_MODE_CHOICES = [
    ('follow_global', _('Follow Global')),
    ('force_local', _('Force Local Ping')),
    ('force_ssh', _('Force SSH Jumphost')),
]

SCHEDULE_MODE_CHOICES = [
    ('follow_global', _('Follow Global')),
    ('custom_on', _('Custom On')),
    ('custom_off', _('Custom Off')),
]

CUSTOM_INTERVAL_CHOICES = [
    (5, _('Every 5 minutes')),
    (15, _('Every 15 minutes')),
    (30, _('Every 30 minutes')),
    (60, _('Hourly')),
    (360, _('Every 6 hours')),
    (720, _('Every 12 hours')),
    (1440, _('Daily')),
    (10080, _('Weekly')),
]


class PrefixSchedule(models.Model):
    """Per-prefix scheduling overrides for auto-scan/discover."""

    prefix = models.OneToOneField(
        to='ipam.Prefix',
        on_delete=models.CASCADE,
        related_name='ping_schedule',
    )
    scan_mode = models.CharField(
        max_length=20,
        choices=SCHEDULE_MODE_CHOICES,
        default='follow_global',
        verbose_name=_('Scan Mode'),
    )
    scan_interval = models.IntegerField(
        default=60,
        choices=CUSTOM_INTERVAL_CHOICES,
        verbose_name=_('Scan Interval'),
    )
    discover_mode = models.CharField(
        max_length=20,
        choices=SCHEDULE_MODE_CHOICES,
        default='follow_global',
        verbose_name=_('Discover Mode'),
    )
    discover_interval = models.IntegerField(
        default=1440,
        choices=CUSTOM_INTERVAL_CHOICES,
        verbose_name=_('Discover Interval'),
    )
    stale_mode = models.CharField(
        max_length=20,
        choices=STALE_MODE_CHOICES,
        default='follow_global',
        verbose_name=_('Stale Detection'),
        help_text=_('Follow global stale settings or exclude this prefix from stale tagging and auto-removal'),
    )
    ping_mode = models.CharField(
        max_length=20,
        choices=PING_MODE_CHOICES,
        default='follow_global',
        verbose_name=_('Ping Mode'),
        help_text=_('Follow global jumphost setting, force local ping, or force a specific SSH jumphost'),
    )
    custom_jumphost = models.ForeignKey(
        'SSHJumpHost',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='+',
        help_text=_('Used when Ping Mode is Force SSH Jumphost'),
    )

    class Meta:
        verbose_name = _('Prefix Schedule')
        verbose_name_plural = _('Prefix Schedules')

    def __str__(self):
        return f'Schedule for {self.prefix}'

    def is_scan_enabled(self, global_settings):
        if self.scan_mode == 'custom_on':
            return True
        if self.scan_mode == 'custom_off':
            return False
        return global_settings.auto_scan_enabled

    def get_effective_scan_interval(self, global_settings):
        if self.scan_mode == 'custom_on':
            return self.scan_interval
        return global_settings.auto_scan_interval

    def is_discover_enabled(self, global_settings):
        if self.discover_mode == 'custom_on':
            return True
        if self.discover_mode == 'custom_off':
            return False
        return global_settings.auto_discover_enabled

    def get_effective_discover_interval(self, global_settings):
        if self.discover_mode == 'custom_on':
            return self.discover_interval
        return global_settings.auto_discover_interval

    def get_effective_jumphost(self, global_settings):
        """Returns SSHJumpHost or None (meaning: use local ping)."""
        if self.ping_mode == 'force_local':
            return None
        if self.ping_mode == 'force_ssh':
            return self.custom_jumphost or global_settings.default_jumphost
        # follow_global
        if global_settings.ssh_jumphost_enabled:
            return global_settings.default_jumphost
        return None
