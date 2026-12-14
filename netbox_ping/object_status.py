"""
Read-only "Ping Status" column for the Device and Virtual Machine tables.

It aggregates the stored PingResult records of an object's own addresses: nothing is probed or written. The data
for every row of the current page is loaded in a fixed number of queries the first time a cell is rendered, so a
hidden column costs nothing. Every address, result and interface name is filtered by the viewing user's object
permissions.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass

import django_tables2 as tables
from django.db.models import Case, IntegerField, Value, When
from django.utils import timezone
from django.utils.formats import date_format
from django.utils.html import escape, format_html, format_html_join
from django.utils.timesince import timesince
from django.utils.translation import gettext, gettext_lazy as _, pgettext_lazy
from netbox.context import current_request

from .models import PingResult

__all__ = ('DevicePingColumn', 'VirtualMachinePingColumn', 'aggregate')

#: IPAddress roles shared between several objects; they say nothing about one object's own reachability.
SHARED_ROLES = frozenset({'anycast', 'vip', 'vrrp', 'hsrp', 'glbp', 'carp'})

#: Addresses listed in one tooltip; the rest are only counted.
MAX_LISTED = 10
CHUNK = 1000

UP, PARTIAL, DOWN, UNKNOWN, NOT_CHECKED, NO_IP = 'up', 'partial', 'down', 'unknown', 'not_checked', 'no_ip'
SKIPPED, UNCHECKED = 'skipped', 'unchecked'

#: Ascending order of the column: what needs attention first.
SORT_ORDER = (DOWN, PARTIAL, UNKNOWN, NOT_CHECKED, UP, NO_IP)

STATES = {
    UP: ('success', pgettext_lazy('ping status', 'Up')),
    PARTIAL: ('warning', pgettext_lazy('ping status', 'Partial')),
    DOWN: ('danger', pgettext_lazy('ping status', 'Down')),
    UNKNOWN: ('secondary', pgettext_lazy('ping status', 'Unknown')),
    NOT_CHECKED: ('secondary', pgettext_lazy('ping status', 'Not checked')),
    NO_IP: ('secondary', pgettext_lazy('ping status', 'No IP')),
}
OBSERVATIONS = {
    UP: pgettext_lazy('ping status', 'Up'),
    DOWN: pgettext_lazy('ping status', 'Down'),
    SKIPPED: pgettext_lazy('ping status', 'Skipped'),
    UNCHECKED: pgettext_lazy('ping status', 'Not checked'),
}


@dataclass
class Address:
    pk: int
    address: str
    interface: str = ''
    primary: bool = False
    observation: str = UNCHECKED
    rtt: float | None = None
    last_checked: object = None


def aggregate(observations):
    """Combined state of per-address observations. Only a confirmed result can make an object up or down."""
    counts = Counter(observations)
    total = sum(counts.values())
    if not total:
        return NO_IP
    if counts[UP]:
        return PARTIAL if counts[DOWN] else UP
    if counts[DOWN] == total:
        return DOWN
    if counts[UNCHECKED] == total:
        return NOT_CHECKED
    return UNKNOWN


def _observation(row):
    if row is None or row['last_checked'] is None:
        return UNCHECKED
    if row['is_skipped']:
        return SKIPPED
    return UP if row['is_reachable'] else DOWN


def _chunks(values):
    values = list(values)
    for start in range(0, len(values), CHUNK):
        yield values[start:start + CHUNK]


def load_addresses(records, user, parent):
    """
    ``{record.pk: [Address, ...]}`` for devices (``parent='device'``) or virtual machines. Only the object's own
    interfaces and primary addresses are considered: a virtual machine never inherits from its host.
    """
    from dcim.models import Interface
    from ipam.models import IPAddress
    from virtualization.models import VMInterface

    interface_model, relation, owner_field = {
        'device': (Interface, 'interface', 'device_id'),
        'virtual_machine': (VMInterface, 'vminterface', 'virtual_machine_id'),
    }[parent]
    records = {record.pk: record for record in records}
    primary = {
        pk: {value for value in (record.primary_ip4_id, record.primary_ip6_id) if value}
        for pk, record in records.items()
    }
    out_of_band = {pk: getattr(record, 'oob_ip_id', None) for pk, record in records.items()}

    owner = f'{relation}__{owner_field}'
    fields = ('pk', 'address', 'role', f'{relation}__pk', f'{relation}__name', f'{relation}__enabled', owner)
    visible = IPAddress.objects.restrict(user, 'view')
    rows = []
    for chunk in _chunks(records):
        rows += visible.filter(**{f'{owner}__in': chunk}).values(*fields)
    # Primary addresses that are not on one of these objects' interfaces (for example the outside of a NAT).
    found = {(row[owner], row['pk']) for row in rows}
    missing = {ip for pk, ips in primary.items() for ip in ips if (pk, ip) not in found}
    elsewhere = {}
    for chunk in _chunks(missing):
        elsewhere.update({row['pk']: row for row in visible.filter(pk__in=chunk).values(*fields)})

    selected = {pk: {} for pk in records}  # keyed by IPAddress pk: each address counts once

    def add(pk, row, own_interface):
        if row['role'] in SHARED_ROLES or (row['pk'] == out_of_band[pk] and row['pk'] not in primary[pk]):
            return
        if own_interface and not row[f'{relation}__enabled']:
            return
        selected[pk][row['pk']] = (
            Address(pk=row['pk'], address=str(row['address']), primary=row['pk'] in primary[pk]),
            row[f'{relation}__pk'] if own_interface else None,
            row[f'{relation}__name'] if own_interface else '',
        )

    for row in rows:
        add(row[owner], row, own_interface=True)
    for pk, ips in primary.items():
        for ip in ips:
            if (pk, ip) not in found and ip in elsewhere:
                add(pk, elsewhere[ip], own_interface=False)

    ip_ids = {ip for entries in selected.values() for ip in entries}
    interface_ids = {interface for entries in selected.values() for _a, interface, _n in entries.values() if interface}
    results, named = {}, set()
    for chunk in _chunks(ip_ids):
        for row in PingResult.objects.restrict(user, 'view').filter(ip_address_id__in=chunk).values(
            'ip_address_id', 'is_reachable', 'is_skipped', 'response_time_ms', 'last_checked',
        ):
            results[row['ip_address_id']] = row
    for chunk in _chunks(interface_ids):
        named.update(interface_model.objects.restrict(user, 'view').filter(pk__in=chunk).values_list('pk', flat=True))

    addresses = {}
    for pk, entries in selected.items():
        addresses[pk] = []
        for ip, (address, interface, name) in entries.items():
            result = results.get(ip)
            address.interface = name if interface in named else ''
            address.observation = _observation(result)
            if result:
                address.rtt = result['response_time_ms']
                address.last_checked = result['last_checked']
            addresses[pk].append(address)
        addresses[pk].sort(key=lambda a: (not a.primary, a.interface, a.address))
    return addresses


def _may_view(user):
    return user is not None and user.has_perm('ipam.view_ipaddress') and user.has_perm('netbox_ping.view_pingresult')


def _describe(address):
    head = format_html('<strong>{}</strong>', address.address)
    details = [value for value in (address.interface, gettext('Primary') if address.primary else '') if value]
    state = [str(OBSERVATIONS[address.observation])]
    if address.observation == UP and address.rtt is not None:
        state.append(f'{address.rtt:.1f} ms')
    if address.last_checked:
        checked = timezone.localtime(address.last_checked)
        state.append(gettext('%(time)s (%(age)s ago)') % {
            'time': date_format(checked, 'SHORT_DATETIME_FORMAT'), 'age': timesince(address.last_checked),
        })
    return format_html(
        '<div class="mt-1">{}{}<br>{}</div>',
        head, format_html_join('', ' · {}', ((value,) for value in details)), ' · '.join(state),
    )


def render_status(addresses):
    """Badge with a tooltip listing the addresses behind it."""
    state = aggregate(address.observation for address in addresses)
    color, label = STATES[state]
    if not addresses:
        return format_html('<span class="badge text-bg-{}">{}</span>', color, label)
    counts = Counter(address.observation for address in addresses)
    summary = ' · '.join(
        f'{OBSERVATIONS[key]}: {counts[key]}' for key in (UP, DOWN, SKIPPED, UNCHECKED) if counts[key]
    )
    hidden = len(addresses) - MAX_LISTED
    title = format_html(
        '<div class="text-start">{}<br>{}{}{}</div>',
        gettext('Last known results, not a live check'),
        summary,
        format_html_join('', '{}', ((_describe(address),) for address in addresses[:MAX_LISTED])),
        format_html('<div class="mt-1">{}</div>', gettext('%(count)d more') % {'count': hidden}) if hidden > 0 else '',
    )
    return format_html(
        '<span class="badge text-bg-{}" tabindex="0" data-bs-toggle="tooltip" data-bs-html="true" title="{}">{}</span>',
        color, escape(title), label,  # HTML inside an attribute: escaped a second time
    )


class _ObjectPingColumn(tables.Column):
    parent = None
    table_name = None

    def __init__(self, **kwargs):
        kwargs.setdefault('verbose_name', _('Ping Status'))
        # empty_values=(): the records have no such attribute, render anyway
        super().__init__(empty_values=(), orderable=True, **kwargs)

    def order(self, queryset, is_descending):
        """
        Sort the whole (filtered) queryset by the state the user would see. The states are computed by the same code
        as the badges, so permissions and exclusion rules cannot differ. This reads every object in the queryset,
        and therefore only happens while the column is shown.
        """
        request = current_request.get()
        user = getattr(request, 'user', None)
        if not _may_view(user) or not self._shown(request):
            return queryset, True  # unsorted: the column shows nothing to sort by
        groups = defaultdict(list)
        for pk, rank in self._ranks(queryset, request).items():
            groups[rank].append(pk)
        rank = Case(
            *(When(pk__in=pks, then=Value(value)) for value, pks in groups.items()),
            default=Value(len(SORT_ORDER)),
            output_field=IntegerField(),
        )
        return queryset.order_by(
            rank.desc() if is_descending else rank.asc(), *queryset.model._meta.ordering, 'pk',
        ), True

    def _shown(self, request):
        """A saved sort order outlives the column: do no work for it once the column is removed."""
        if 'sort' in request.GET or 'ping_status' in request.GET.get('include_columns', ''):
            return True
        config = getattr(request.user, 'config', None)
        return config is not None and 'ping_status' in (config.get(f'tables.{self.table_name}.columns') or ())

    def _ranks(self, queryset, request):
        """``{pk: position in SORT_ORDER}``, remembered on the request (a table may be ordered twice)."""
        cache = request.__dict__.setdefault('_netbox_ping_ranks', {}).setdefault(self.parent, {})
        fields = ['pk', 'primary_ip4_id', 'primary_ip6_id'] + (['oob_ip_id'] if self.parent == 'device' else [])
        records = [r for r in queryset.order_by().values_list(*fields, named=True) if r.pk not in cache]
        for chunk in _chunks(records):
            for pk, addresses in load_addresses(chunk, request.user, self.parent).items():
                cache[pk] = SORT_ORDER.index(aggregate(address.observation for address in addresses))
        return cache

    def _addresses(self, record, table):
        """The record's addresses, or None if the user may not see them. Cached on this request's table."""
        request = getattr(table, 'request', None) or current_request.get()
        user = getattr(request, 'user', None)
        if not _may_view(user):
            return None
        cache = getattr(table, '_netbox_ping_addresses', None)
        if cache is None:
            cache = table._netbox_ping_addresses = {}
        if record.pk not in cache:
            page = [row.record for row in table.paginated_rows]
            cache.update(load_addresses([record, *page], user, self.parent))
        return cache[record.pk]

    def render(self, record, table):
        addresses = self._addresses(record, table)
        if addresses is None:
            return format_html('<span class="text-muted">{}</span>', '—')
        return render_status(addresses)

    def value(self, record, table):
        """Plain text for exports."""
        addresses = self._addresses(record, table)
        if addresses is None:
            return ''
        return str(STATES[aggregate(address.observation for address in addresses)][1])


class DevicePingColumn(_ObjectPingColumn):
    parent = 'device'
    table_name = 'DeviceTable'


class VirtualMachinePingColumn(_ObjectPingColumn):
    parent = 'virtual_machine'
    table_name = 'VirtualMachineTable'
