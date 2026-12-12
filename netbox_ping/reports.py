"""Audit report registry for netbox-ping.

Each report is a class exposing:
  - key: URL slug
  - title: human label
  - description: one-liner
  - columns: list of (field_key, header_label) tuples used for both
    on-screen rendering and CSV export
  - get_queryset(filters): returns the filtered rows for this report
  - row(obj): returns a dict keyed by column field_key with display values
"""

from django.db.models import Count, Q
from django.utils import timezone
from django.utils.translation import gettext, gettext_lazy as _

from .utils import has_unconstrained_perm
from .models import (
    DnsHistory,
    PingHistory,
    PingResult,
    ScanEvent,
    SubnetScanResult,
    UptimeReset,
)


def _clamp_range(start, end):
    """Normalize a date-range filter into aware datetime bounds."""
    if start:
        start = timezone.make_aware(
            timezone.datetime.combine(start, timezone.datetime.min.time()),
        ) if timezone.is_naive(timezone.datetime.combine(start, timezone.datetime.min.time())) else start
    if end:
        end = timezone.make_aware(
            timezone.datetime.combine(end, timezone.datetime.max.time()),
        ) if timezone.is_naive(timezone.datetime.combine(end, timezone.datetime.max.time())) else end
    return start, end


def _apply_ip_filter(queryset, ip_input, relation_prefix='ip_address'):
    """Apply IP address filter to queryset.

    If input is a CIDR (contains '/'), match IPs contained in that network.
    Otherwise, match the specific host IP (ignoring mask).
    """
    if not ip_input:
        return queryset
    ip_input = ip_input.strip()
    if '/' in ip_input:
        # CIDR — match IPs inside this network
        return queryset.filter(**{f'{relation_prefix}__address__net_contained_or_equal': ip_input})
    # Single IP — match by host (ignore mask)
    return queryset.filter(**{f'{relation_prefix}__address__net_host': ip_input})


def _visible_ips(user):
    from ipam.models import IPAddress
    return IPAddress.objects.restrict(user, 'view')


def _visible_prefixes(user):
    from ipam.models import Prefix
    return Prefix.objects.restrict(user, 'view')


def _needs_restriction(user):
    """Superusers see everything; anonymous / missing users see nothing via restrict()."""
    return user is None or not getattr(user, 'is_superuser', False)


def _restrict_ip(queryset, user, field='ip_address', nullable=False):
    """Limit rows to IP addresses the user may view (object-level permissions)."""
    if not _needs_restriction(user):
        return queryset
    if user is None:
        return queryset.none()
    q = Q(**{f'{field}__in': _visible_ips(user)})
    if nullable:
        q |= Q(**{f'{field}__isnull': True})
    return queryset.filter(q)


def _restrict_prefix(queryset, user, field='prefix', nullable=False):
    """Limit rows to prefixes the user may view (object-level permissions)."""
    if not _needs_restriction(user):
        return queryset
    if user is None:
        return queryset.none()
    q = Q(**{f'{field}__in': _visible_prefixes(user)})
    if nullable:
        q |= Q(**{f'{field}__isnull': True})
    return queryset.filter(q)


class BaseReport:
    key = ''
    title = ''
    description = ''
    columns = []  # list of (field_key, header_label)

    def get_queryset(self, filters, user=None):
        """Return rows for the report, restricted to objects ``user`` may view."""
        raise NotImplementedError

    def row(self, obj):
        raise NotImplementedError

    def header_labels(self):
        return [str(label) for _key, label in self.columns]

    def field_keys(self):
        return [key for key, _label in self.columns]


class SLAReport(BaseReport):
    """Per-IP uptime summary over the selected date range.

    Calculates uptime percentage directly from PingHistory filtered by
    the date range (not the stored uptime_24h/etc. properties) so it
    exactly reflects the requested window.
    """
    key = 'sla'
    title = _('SLA / Uptime Summary')
    description = _('Per-IP uptime percentage over the date range.')
    columns = [
        ('ip_address', _('IP Address')),
        ('dns_name', _('DNS Name')),
        ('up_pings', _('Up Pings')),
        ('total_pings', _('Total Pings')),
        ('uptime_pct', _('Uptime %')),
        ('last_seen', _('Last Seen')),
        ('resets_in_range', _('Resets in Range')),
    ]

    def get_queryset(self, filters, user=None):
        start, end = filters.get('start'), filters.get('end')

        history = _restrict_ip(PingHistory.objects.restrict(user, 'view'), user)
        if start:
            history = history.filter(checked_at__gte=start)
        if end:
            history = history.filter(checked_at__lte=end)

        # Group by ip_address, compute up and total
        per_ip = history.values('ip_address').annotate(
            up_pings=Count('id', filter=Q(is_reachable=True)),
            total_pings=Count('id'),
        )
        ip_ids = [row['ip_address'] for row in per_ip]
        stats_by_ip = {row['ip_address']: row for row in per_ip}

        # Get PingResult for dns_name and last_seen + apply scope filters
        qs = _restrict_ip(
            PingResult.objects.restrict(user, 'view').filter(ip_address_id__in=ip_ids), user,
        ).select_related('ip_address')
        if filters.get('tenant_id'):
            qs = qs.filter(ip_address__tenant_id=filters['tenant_id'])
        qs = _apply_ip_filter(qs, filters.get('ip_address'))

        # Attach computed stats
        for row in qs:
            stats = stats_by_ip.get(row.ip_address_id, {'up_pings': 0, 'total_pings': 0})
            row._up_pings = stats['up_pings']
            row._total_pings = stats['total_pings']
            row._uptime_pct = (
                round(stats['up_pings'] / stats['total_pings'] * 100, 2)
                if stats['total_pings'] > 0 else None
            )
            row._resets_in_range = UptimeReset.objects.filter(
                ip_address=row.ip_address,
                reset_at__gte=start if start else timezone.now() - timezone.timedelta(days=36500),
                reset_at__lte=end if end else timezone.now(),
            ).count()

        return sorted(qs, key=lambda r: (r._uptime_pct or 0))

    def row(self, obj):
        return {
            'ip_address': str(obj.ip_address),
            'dns_name': obj.dns_name or '',
            'up_pings': obj._up_pings,
            'total_pings': obj._total_pings,
            'uptime_pct': f'{obj._uptime_pct}%' if obj._uptime_pct is not None else '—',
            'last_seen': obj.last_seen.isoformat() if obj.last_seen else '',
            'resets_in_range': obj._resets_in_range,
        }


class IncidentReport(BaseReport):
    """All ScanEvents in the date range — down/up/stale/discover/DNS events."""
    key = 'incidents'
    title = _('Incident Log')
    description = _('State-change events (up/down/stale/discovered/DNS changed).')
    columns = [
        ('created_at', _('Timestamp')),
        ('event_type', _('Event')),
        ('ip_address', _('IP Address')),
        ('prefix', _('Prefix')),
        ('detail', _('Detail')),
    ]

    def get_queryset(self, filters, user=None):
        qs = ScanEvent.objects.select_related('ip_address', 'prefix').order_by('-created_at')
        qs = _restrict_prefix(_restrict_ip(qs, user, nullable=True), user, nullable=True)
        # Removal events outlive their IPAddress and carry the address in ``detail``; object constraints can no
        # longer be evaluated for them, so only users who may view every address see them.
        if _needs_restriction(user) and not (user and has_unconstrained_perm(user, 'ipam.view_ipaddress')):
            qs = qs.exclude(ip_address__isnull=True)
        start, end = filters.get('start'), filters.get('end')
        if start:
            qs = qs.filter(created_at__gte=start)
        if end:
            qs = qs.filter(created_at__lte=end)
        qs = _apply_ip_filter(qs, filters.get('ip_address'))
        if filters.get('tenant_id'):
            qs = qs.filter(ip_address__tenant_id=filters['tenant_id'])
        return qs

    def row(self, obj):
        detail = ''
        if obj.detail:
            # Flatten JSON detail into a short string
            try:
                detail = ', '.join(f'{k}={v}' for k, v in obj.detail.items())
            except AttributeError:
                detail = str(obj.detail)
        return {
            'created_at': obj.created_at.isoformat(),
            'event_type': str(obj.get_event_type_display()),
            'ip_address': str(obj.ip_address) if obj.ip_address else '',
            'prefix': str(obj.prefix) if obj.prefix else '',
            'detail': detail,
        }


class UptimeResetReport(BaseReport):
    """Audit log of every uptime reset in the date range."""
    key = 'resets'
    title = _('Uptime Reset Audit')
    description = _('Every uptime reset with user, reason, and before/after snapshot.')
    columns = [
        ('reset_at', _('Reset Timestamp')),
        ('ip_address', _('IP Address')),
        ('reset_by', _('Reset By')),
        ('reason', _('Reason')),
        ('ping_count_at_reset', _('Ping Count')),
        ('uptime_24h_at_reset', _('24h % (before)')),
        ('uptime_7d_at_reset', _('7d % (before)')),
        ('uptime_30d_at_reset', _('30d % (before)')),
        ('uptime_all_time_at_reset', _('All-time % (before)')),
    ]

    def get_queryset(self, filters, user=None):
        qs = _restrict_ip(UptimeReset.objects.select_related('ip_address', 'reset_by').order_by('-reset_at'), user)
        start, end = filters.get('start'), filters.get('end')
        if start:
            qs = qs.filter(reset_at__gte=start)
        if end:
            qs = qs.filter(reset_at__lte=end)
        qs = _apply_ip_filter(qs, filters.get('ip_address'))
        if filters.get('tenant_id'):
            qs = qs.filter(ip_address__tenant_id=filters['tenant_id'])
        return qs

    def row(self, obj):
        def fmt_pct(v):
            return f'{v}%' if v is not None else '—'
        return {
            'reset_at': obj.reset_at.isoformat(),
            'ip_address': str(obj.ip_address),
            'reset_by': obj.reset_by.username if obj.reset_by else '—',
            'reason': obj.reason,
            'ping_count_at_reset': obj.ping_count_at_reset,
            'uptime_24h_at_reset': fmt_pct(obj.uptime_24h_at_reset),
            'uptime_7d_at_reset': fmt_pct(obj.uptime_7d_at_reset),
            'uptime_30d_at_reset': fmt_pct(obj.uptime_30d_at_reset),
            'uptime_all_time_at_reset': fmt_pct(obj.uptime_all_time_at_reset),
        }


class CoverageReport(BaseReport):
    """DNS changes in range + per-prefix scan coverage summary.

    Two-section report combined into a single table via 'section' column.
    """
    key = 'coverage'
    title = _('DNS Changes + Prefix Coverage')
    description = _('DNS change log and per-prefix scan summary.')
    columns = [
        ('section', _('Section')),
        ('timestamp', _('Timestamp')),
        ('target', _('Prefix / IP')),
        ('detail', _('Detail')),
        ('utilization', _('Utilization %')),
    ]

    def get_queryset(self, filters, user=None):
        start, end = filters.get('start'), filters.get('end')
        rows = []

        # DNS changes
        dns = _restrict_ip(DnsHistory.objects.select_related('ip_address').order_by('-changed_at'), user)
        if start:
            dns = dns.filter(changed_at__gte=start)
        if end:
            dns = dns.filter(changed_at__lte=end)
        dns = _apply_ip_filter(dns, filters.get('ip_address'))
        if filters.get('tenant_id'):
            dns = dns.filter(ip_address__tenant_id=filters['tenant_id'])
        for d in dns:
            rows.append({
                'section': gettext('DNS Change'),
                'timestamp': d.changed_at,
                'target': str(d.ip_address),
                'detail': f'"{d.old_dns_name}" → "{d.new_dns_name}"',
                'utilization': None,
            })

        # Prefix coverage — filter by last_scanned inside range
        prefixes = _restrict_prefix(
            SubnetScanResult.objects.restrict(user, 'view').select_related('prefix').order_by('-last_scanned'), user,
        )
        if start:
            prefixes = prefixes.filter(last_scanned__gte=start)
        if end:
            prefixes = prefixes.filter(last_scanned__lte=end)
        if filters.get('tenant_id'):
            prefixes = prefixes.filter(prefix__tenant_id=filters['tenant_id'])
        for p in prefixes:
            rows.append({
                'section': gettext('Prefix Scan'),
                'timestamp': p.last_scanned,
                'target': str(p.prefix),
                'detail': (
                    f'up={p.hosts_up} down={p.hosts_down} '
                    f'stale={p.hosts_stale} new={p.hosts_new} '
                    f'total={p.total_hosts}'
                ),
                'utilization': p.utilization,
            })

        # Sort combined by timestamp desc
        rows.sort(key=lambda r: r['timestamp'] or timezone.now(), reverse=True)
        return rows

    def row(self, obj):
        # obj is already a dict for CoverageReport
        return {
            'section': obj['section'],
            'timestamp': obj['timestamp'].isoformat() if obj['timestamp'] else '',
            'target': obj['target'],
            'detail': obj['detail'],
            'utilization': f'{obj["utilization"]}%' if obj['utilization'] is not None else '—',
        }


REPORT_REGISTRY = {
    cls.key: cls() for cls in (
        SLAReport,
        IncidentReport,
        UptimeResetReport,
        CoverageReport,
    )
}
