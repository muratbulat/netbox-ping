import django_tables2 as tables
from django.utils.translation import gettext_lazy as _
from netbox.tables import NetBoxTable, columns
from utilities.tables import register_table_column
from ipam.tables import IPAddressTable, AnnotatedIPAddressTable, PrefixTable
from dcim.tables import DeviceTable
from virtualization.tables import VirtualMachineTable
from .models import PingResult, PingHistory, SubnetScanResult, DnsHistory
from .object_status import DevicePingColumn, VirtualMachinePingColumn


def _uptime_cell(value, record):
    """Render uptime % as a colored badge."""
    from django.utils.safestring import mark_safe
    if value is None:
        return mark_safe('<span class="text-muted">—</span>')
    color = record.uptime_color(value)
    return mark_safe(f'<span class="badge text-bg-{color}">{value}%</span>')


class PingResultTable(NetBoxTable):
    """Table for the PingResult list view."""

    ip_address = tables.Column(
        linkify=True,
        verbose_name=_('IP Address'),
    )
    status = columns.TemplateColumn(
        template_name='netbox_ping/inc/col_pingresult_status.html',
        verbose_name=_('Status'),
        order_by='is_reachable',
    )
    response_time_ms = tables.Column(
        verbose_name=_('RTT (ms)'),
    )
    dns_name = tables.Column(
        verbose_name=_('DNS Name'),
    )
    consecutive_down_count = tables.Column(
        verbose_name=_('Down Count'),
    )
    last_seen = tables.DateTimeColumn(
        verbose_name=_('Last Seen'),
    )
    last_checked = tables.DateTimeColumn(
        verbose_name=_('Last Checked'),
    )
    uptime_24h = tables.Column(
        accessor='uptime_24h',
        verbose_name=_('Uptime 24h'),
        orderable=False,
    )
    uptime_7d = tables.Column(
        accessor='uptime_7d',
        verbose_name=_('Uptime 7d'),
        orderable=False,
    )
    uptime_30d = tables.Column(
        accessor='uptime_30d',
        verbose_name=_('Uptime 30d'),
        orderable=False,
    )
    uptime_all_time = tables.Column(
        accessor='uptime_all_time',
        verbose_name=_('Uptime All-time'),
        orderable=False,
    )
    history = columns.TemplateColumn(
        template_name='netbox_ping/inc/col_history_button.html',
        verbose_name=_('History'),
        orderable=False,
    )
    actions = columns.ActionsColumn(
        actions=('delete',),
    )

    def render_uptime_24h(self, value, record):
        return _uptime_cell(value, record)

    def render_uptime_7d(self, value, record):
        return _uptime_cell(value, record)

    def render_uptime_30d(self, value, record):
        return _uptime_cell(value, record)

    def render_uptime_all_time(self, value, record):
        return _uptime_cell(value, record)

    class Meta(NetBoxTable.Meta):
        model = PingResult
        fields = (
            'pk', 'id', 'ip_address', 'status', 'response_time_ms',
            'dns_name', 'consecutive_down_count',
            'uptime_24h', 'uptime_7d', 'uptime_30d', 'uptime_all_time',
            'last_seen', 'last_checked', 'history', 'actions',
        )
        default_columns = (
            'ip_address', 'status', 'response_time_ms',
            'dns_name', 'uptime_24h', 'uptime_7d', 'uptime_all_time',
            'consecutive_down_count', 'last_seen', 'last_checked',
            'history',
        )


class PingHistoryTable(NetBoxTable):
    """Table for the PingHistory list view."""

    ip_address = tables.Column(
        linkify=True,
        verbose_name=_('IP Address'),
    )
    checked_at = tables.DateTimeColumn(
        verbose_name=_('Checked At'),
    )
    status = columns.TemplateColumn(
        template_name='netbox_ping/inc/col_pinghistory_status.html',
        verbose_name=_('Status'),
        order_by='is_reachable',
    )
    response_time_ms = tables.Column(
        verbose_name=_('RTT (ms)'),
    )
    dns_name = tables.Column(
        verbose_name=_('DNS Name'),
    )
    actions = columns.ActionsColumn(
        actions=('delete',),
    )

    class Meta(NetBoxTable.Meta):
        model = PingHistory
        fields = (
            'pk', 'id', 'ip_address', 'checked_at', 'status',
            'response_time_ms', 'dns_name', 'actions',
        )
        default_columns = (
            'ip_address', 'checked_at', 'status',
            'response_time_ms', 'dns_name',
        )


class SubnetScanResultTable(NetBoxTable):
    """Table for the SubnetScanResult list view."""

    prefix = tables.Column(
        linkify=True,
        verbose_name=_('Prefix'),
    )
    total_hosts = tables.Column(verbose_name=_('Total Hosts'))
    hosts_up = tables.Column(verbose_name=_('Hosts Up'))
    hosts_down = tables.Column(verbose_name=_('Hosts Down'))
    hosts_skipped = tables.Column(verbose_name=_('Hosts Skipped'))
    hosts_stale = tables.Column(verbose_name=_('Hosts Stale'))
    hosts_new = tables.Column(verbose_name=_('Hosts New'))
    last_scanned = tables.DateTimeColumn(verbose_name=_('Last Scanned'))
    last_discovered = tables.DateTimeColumn(verbose_name=_('Last Discovered'))
    next_scan_at = tables.DateTimeColumn(verbose_name=_('Next Scan'))
    next_discover_at = tables.DateTimeColumn(verbose_name=_('Next Discover'))
    actions = columns.ActionsColumn(
        actions=('delete',),
    )

    class Meta(NetBoxTable.Meta):
        model = SubnetScanResult
        fields = (
            'pk', 'id', 'prefix', 'total_hosts', 'hosts_up',
            'hosts_down', 'hosts_skipped', 'hosts_stale', 'hosts_new',
            'last_scanned', 'next_scan_at', 'last_discovered', 'next_discover_at', 'actions',
        )
        default_columns = (
            'prefix', 'total_hosts', 'hosts_up', 'hosts_down',
            'hosts_stale', 'hosts_new', 'last_scanned', 'next_scan_at',
        )


class DnsHistoryTable(tables.Table):
    """Table for DNS change history on the IP address ping tab."""

    changed_at = tables.DateTimeColumn(verbose_name=_('Changed At'))
    old_dns_name = tables.Column(verbose_name=_('Old DNS Name'))
    new_dns_name = tables.Column(verbose_name=_('New DNS Name'))

    class Meta:
        model = DnsHistory
        fields = ('changed_at', 'old_dns_name', 'new_dns_name')
        attrs = {'class': 'table table-hover'}


# ─── Register extra columns on core NetBox tables ────────────

# Ping status on IPAddress tables (both base and annotated variants)
for ip_table in (IPAddressTable, AnnotatedIPAddressTable):
    register_table_column(
        columns.TemplateColumn(
            template_name='netbox_ping/inc/col_ip_ping_status.html',
            verbose_name=_('Ping Status'),
            order_by='ping_result__is_reachable',
        ),
        'ping_status',
        ip_table,
    )

# Scan status on Prefix table
register_table_column(
    columns.TemplateColumn(
        template_name='netbox_ping/inc/col_prefix_scan_status.html',
        verbose_name=_('Ping Status'),
        order_by='scan_result__hosts_up',
    ),
    'ping_status',
    PrefixTable,
)

# Aggregate status on Device and Virtual Machine tables (optional: not in their default columns)
register_table_column(DevicePingColumn(), 'ping_status', DeviceTable)
register_table_column(VirtualMachinePingColumn(), 'ping_status', VirtualMachineTable)
