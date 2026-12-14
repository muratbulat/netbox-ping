"""Web UI views for netbox-ping.

Permission model
================

Every action view requires an authenticated user, the plugin permission listed
below AND object-level visibility of the target object: targets are always
fetched through ``Model.objects.restrict(request.user, 'view')`` so NetBox
object-permission constraints are honoured (a 404 is returned for objects the
user cannot see). All state-changing endpoints are POST-only (CSRF protected
by Django's middleware); a GET returns 405.

=====================================  =================================================================
Boundary / endpoint                    Required permission(s)
=====================================  =================================================================
Read: lists, details, tabs, panels     view_<model> (generic views apply ``restrict()``)
Monitoring: Ping Now, Scan prefix,     netbox_ping.add_pinghistory (each ping/scan records history;
  Bulk scan                              read-only users never hold an ``add`` permission)
                                       + view on the target IPAddress / Prefix
Discovery: Discover prefix,            netbox_ping.add_pingresult + ipam.add_ipaddress
  Bulk discover                          + view on the target Prefix
Uptime reset                           netbox_ping.change_pingresult + view on the target IPAddress
Settings page (read)                   netbox_ping.view_pluginsettings
Settings save, DNS sync options,       netbox_ping.change_pluginsettings
  test email, send digest
Enable stale auto-remove               change_pluginsettings + ipam.delete_ipaddress + explicit
                                         confirmation checkbox (see PluginSettingsForm)
Per-prefix schedule                    netbox_ping.change_prefixschedule (+ add_prefixschedule when
                                         creating) + view on the target Prefix
SSH jumphosts                          netbox_ping.{view,add,change,delete}_sshjumphost
Audit reports                          netbox_ping.view_pinghistory; rows limited to IPs / prefixes
                                         the user may view
=====================================  =================================================================
"""
import logging

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _, gettext_lazy
from django.views import View
from ipam.models import IPAddress, Prefix
from netbox.context import current_request
from netbox.object_actions import BulkDelete, BulkExport
from netbox.plugins import get_plugin_config
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .filtersets import (
    PingHistoryFilterSet,
    PingResultFilterSet,
    SubnetScanResultFilterSet,
)
from .forms import (
    PingHistoryFilterForm,
    PingResultFilterForm,
    PluginSettingsForm,
    PrefixScheduleForm,
    SSHJumpHostForm,
    may_redirect_probes,
    SubnetScanResultFilterForm,
)
from .models import DIGEST_BACKLOG_SINCE
from .utils import has_unconstrained_perm
from .models import (
    DnsHistory,
    PingHistory,
    PingResult,
    PluginSettings,
    PrefixSchedule,
    SSHJumpHost,
    SubnetScanResult,
    UptimeReset,
)
from .tables import (
    DnsHistoryTable,
    PingHistoryTable,
    PingResultTable,
    SubnetScanResultTable,
)

logger = logging.getLogger('netbox.netbox_ping')

# Permission boundaries (see module docstring)
PERM_MONITOR = ('netbox_ping.add_pinghistory',)
PERM_DISCOVER = ('netbox_ping.add_pingresult', 'ipam.add_ipaddress')
PERM_RESET_UPTIME = ('netbox_ping.change_pingresult',)
PERM_SETTINGS_VIEW = ('netbox_ping.view_pluginsettings',)
PERM_SETTINGS_CHANGE = ('netbox_ping.change_pluginsettings',)

# Read-only list actions: export and bulk delete only (no Add / Import / Edit).
LIST_ACTIONS = (BulkExport, BulkDelete)

JOB_TIMEOUT = 1800


# ─── Helpers ───────────────────────────────────────────────────

def _restricted_object(model, request, pk, action='view'):
    """Fetch an object through NetBox's object-permission aware queryset (404 if not permitted)."""
    return get_object_or_404(model.objects.restrict(request.user, action), pk=pk)


def _selected_pks(request):
    """Return the explicitly selected integer PKs from a POST body."""
    pks = []
    for value in request.POST.getlist('pk'):
        try:
            pks.append(int(value))
        except (TypeError, ValueError):
            continue
    return pks


def _safe_return_url(request, default):
    url = request.POST.get('return_url') or request.GET.get('return_url')
    if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
        return url
    return default


def _check_discovery_target(prefix):
    """Return an error message if the prefix may not be discovered, else None.

    Delegates to ``netbox_ping.utils.validate_discovery_target`` (raises DiscoveryTargetLimitError).
    """
    from .utils import DiscoveryTargetLimitError, validate_discovery_target

    try:
        validate_discovery_target(prefix)
    except DiscoveryTargetLimitError as e:
        return str(e)
    return None


def _job_link(job):
    return format_html('<a href="{}">{}</a>', job.get_absolute_url(), _('job #%(id)s') % {'id': job.pk})


def _enqueue_scan(request, prefix):
    from .jobs import PrefixScanJob
    return PrefixScanJob.enqueue(
        user=request.user,
        name=f'Prefix Scan: {prefix.prefix}',
        data={'prefix_id': prefix.pk, 'manual': True},
        job_timeout=JOB_TIMEOUT,
    )


def _enqueue_discover(request, prefix):
    from .jobs import PrefixDiscoverJob
    return PrefixDiscoverJob.enqueue(
        user=request.user,
        name=f'Prefix Discover: {prefix.prefix}',
        data={'prefix_id': prefix.pk, 'manual': True},
        job_timeout=JOB_TIMEOUT,
    )


class PostOnlyActionView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Base for state-changing endpoints: POST only (GET -> 405), CSRF enforced by middleware."""
    http_method_names = ('post',)


def _visible_result_count(prefix):
    """Tab badge: count only what the requesting user may see (ViewTab passes no user to the callable)."""
    request = current_request.get()
    if request is None:
        return None
    user = request.user
    return PingResult.objects.restrict(user, 'view').filter(
        ip_address__in=prefix.get_child_ips().restrict(user, 'view')
    ).count() or None


class VisibleIPMixin:
    """Hide (and protect from deletion) rows whose IPAddress the user may not view."""

    def has_permission(self):
        allowed = super().has_permission()
        if allowed:
            self.queryset = self.queryset.filter(
                ip_address__in=IPAddress.objects.restrict(self.request.user, 'view')
            )
        return allowed


class VisiblePrefixMixin:
    """The same for rows that belong to a Prefix."""

    def has_permission(self):
        allowed = super().has_permission()
        if allowed:
            self.queryset = self.queryset.filter(prefix__in=Prefix.objects.restrict(self.request.user, 'view'))
        return allowed


# ─── PingResult CRUD Views ─────────────────────────────────────

class PingResultListView(VisibleIPMixin, generic.ObjectListView):
    queryset = PingResult.objects.select_related('ip_address')
    table = PingResultTable
    filterset = PingResultFilterSet
    filterset_form = PingResultFilterForm
    template_name = 'netbox_ping/pingresult_list.html'
    actions = LIST_ACTIONS


class PingResultView(VisibleIPMixin, generic.ObjectView):
    queryset = PingResult.objects.select_related('ip_address')


class PingResultDeleteView(VisibleIPMixin, generic.ObjectDeleteView):
    queryset = PingResult.objects.all()


class PingResultBulkDeleteView(VisibleIPMixin, generic.BulkDeleteView):
    queryset = PingResult.objects.all()
    filterset = PingResultFilterSet
    table = PingResultTable


# ─── PingHistory CRUD Views ────────────────────────────────────

class PingHistoryListView(VisibleIPMixin, generic.ObjectListView):
    queryset = PingHistory.objects.select_related('ip_address')
    table = PingHistoryTable
    filterset = PingHistoryFilterSet
    filterset_form = PingHistoryFilterForm
    actions = LIST_ACTIONS


class PingHistoryView(VisibleIPMixin, generic.ObjectView):
    queryset = PingHistory.objects.select_related('ip_address')


class PingHistoryDeleteView(VisibleIPMixin, generic.ObjectDeleteView):
    queryset = PingHistory.objects.all()


class PingHistoryBulkDeleteView(VisibleIPMixin, generic.BulkDeleteView):
    queryset = PingHistory.objects.all()
    filterset = PingHistoryFilterSet
    table = PingHistoryTable


# ─── SubnetScanResult CRUD Views ───────────────────────────────

class SubnetScanResultListView(VisiblePrefixMixin, generic.ObjectListView):
    queryset = SubnetScanResult.objects.select_related('prefix')
    table = SubnetScanResultTable
    filterset = SubnetScanResultFilterSet
    filterset_form = SubnetScanResultFilterForm
    actions = LIST_ACTIONS


class SubnetScanResultView(VisiblePrefixMixin, generic.ObjectView):
    queryset = SubnetScanResult.objects.select_related('prefix')


class SubnetScanResultDeleteView(VisiblePrefixMixin, generic.ObjectDeleteView):
    queryset = SubnetScanResult.objects.all()


class SubnetScanResultBulkDeleteView(VisiblePrefixMixin, generic.BulkDeleteView):
    queryset = SubnetScanResult.objects.all()
    filterset = SubnetScanResultFilterSet
    table = SubnetScanResultTable


# ─── Extra Tabs on Core Models ─────────────────────────────────

@register_model_view(Prefix, 'ping', path='ping')
class PrefixPingTab(generic.ObjectChildrenView):
    """Tab on Prefix detail page showing ping results for child IPs.

    The parent Prefix is restricted by ObjectChildrenView (view permission); child
    PingResults are restricted to those the user may view, for IPs the user may view.
    """

    queryset = Prefix.objects.all()
    child_model = PingResult
    table = PingResultTable
    template_name = 'netbox_ping/prefix_ping_tab.html'
    # The custom template renders no bulk-action buttons.
    actions = ()
    tab = ViewTab(
        label=gettext_lazy('Ping Status'),
        badge=lambda obj: _visible_result_count(obj),
        permission='netbox_ping.view_pingresult',
        weight=1500,
    )

    def get_children(self, request, parent):
        visible_ips = parent.get_child_ips().restrict(request.user, 'view')
        return PingResult.objects.restrict(request.user, 'view').filter(
            ip_address__in=visible_ips
        ).select_related('ip_address')

    def get_extra_context(self, request, instance):
        schedule = PrefixSchedule.objects.filter(prefix=instance).first()
        plugin_settings = PluginSettings.load()
        user = request.user
        can_edit_schedule = user.has_perm('netbox_ping.change_prefixschedule') and (
            schedule is not None or user.has_perm('netbox_ping.add_prefixschedule')
        )
        scan_result = SubnetScanResult.objects.restrict(user, 'view').filter(prefix=instance).first()
        return {
            'schedule': schedule,
            'schedule_form': PrefixScheduleForm(instance=schedule),
            'can_edit_schedule': can_edit_schedule,
            'can_monitor': user.has_perms(PERM_MONITOR),
            'can_discover': user.has_perms(PERM_DISCOVER),
            'plugin_settings': plugin_settings,
            'scan_result': scan_result,
        }


@register_model_view(IPAddress, 'ping', path='ping')
class IPAddressPingTab(generic.ObjectView):
    """Tab on IPAddress detail page showing ping status (IP restricted by ObjectView)."""

    queryset = IPAddress.objects.all()
    template_name = 'netbox_ping/ipaddress_ping_tab.html'
    tab = ViewTab(
        label=gettext_lazy('Ping Status'),
        permission='netbox_ping.view_pingresult',
        weight=1500,
    )

    def get_extra_context(self, request, instance):
        user = request.user
        ping_result = PingResult.objects.restrict(user, 'view').filter(ip_address=instance).first()

        can_view_history = user.has_perm('netbox_ping.view_pinghistory')
        if can_view_history:
            history = PingHistory.objects.restrict(user, 'view').filter(
                ip_address=instance
            ).select_related('ip_address')[:50]
            dns_history = DnsHistory.objects.filter(ip_address=instance)[:50]
        else:
            history = PingHistory.objects.none()
            dns_history = DnsHistory.objects.none()

        ctx = {
            'ping_result': ping_result,
            'history_table': PingHistoryTable(history, orderable=False),
            'dns_history_table': DnsHistoryTable(dns_history, orderable=False),
            'can_view_history': can_view_history,
            'can_monitor': user.has_perms(PERM_MONITOR),
        }
        if ping_result:
            windows = [('24h', 24), ('7d', 24 * 7), ('30d', 24 * 30), ('all_time', None)]
            for label, hours in windows:
                stats = ping_result.uptime_percentage(hours=hours)
                if stats:
                    ctx[f'uptime_{label}'] = stats['percentage']
                    ctx[f'uptime_{label}_up'] = stats['up']
                    ctx[f'uptime_{label}_total'] = stats['total']
                    ctx[f'uptime_{label}_color'] = ping_result.uptime_color(stats['percentage'])
                else:
                    ctx[f'uptime_{label}'] = None
                    ctx[f'uptime_{label}_color'] = 'secondary'
            # Last reset event (for banner)
            ctx['last_reset'] = ping_result.last_reset
            # Full reset history (shown in collapsible section)
            ctx['reset_history'] = UptimeReset.objects.filter(
                ip_address=instance,
            ).select_related('reset_by').order_by('-reset_at')[:20]
        return ctx


# ─── Action Views (enqueue background jobs; POST only) ─────────

class PrefixScanActionView(PostOnlyActionView):
    """Enqueue a scan of all existing IPs in a prefix."""
    permission_required = PERM_MONITOR

    def post(self, request, pk):
        prefix = _restricted_object(Prefix, request, pk)
        job = _enqueue_scan(request, prefix)
        messages.info(request, format_html(
            _('Scan {job} enqueued for {prefix}'), job=_job_link(job), prefix=prefix.prefix,
        ))
        return redirect(_safe_return_url(request, prefix.get_absolute_url() + 'ping/'))


class PrefixDiscoverActionView(PostOnlyActionView):
    """Enqueue discovery of new IPs in a prefix."""
    permission_required = PERM_DISCOVER

    def post(self, request, pk):
        prefix = _restricted_object(Prefix, request, pk)
        return_url = _safe_return_url(request, prefix.get_absolute_url() + 'ping/')
        error = _check_discovery_target(prefix)
        if error:
            messages.error(request, error)
            return redirect(return_url)
        job = _enqueue_discover(request, prefix)
        messages.info(request, format_html(
            _('Discover {job} enqueued for {prefix}'), job=_job_link(job), prefix=prefix.prefix,
        ))
        return redirect(return_url)


class BulkPrefixActionView(PostOnlyActionView):
    """Base for bulk prefix actions; requires an explicit selection of prefixes."""
    no_selection_message = ''

    def get_prefixes(self, request):
        pks = _selected_pks(request)
        if not pks:
            return None
        return Prefix.objects.restrict(request.user, 'view').filter(pk__in=pks)

    def post(self, request):
        return_url = _safe_return_url(request, reverse('ipam:prefix_list'))
        prefixes = self.get_prefixes(request)
        if prefixes is None or not prefixes.exists():
            messages.warning(request, self.no_selection_message)
            return redirect(return_url)
        self.process(request, prefixes)
        return redirect(return_url)

    def process(self, request, prefixes):
        raise NotImplementedError


class BulkPrefixScanView(BulkPrefixActionView):
    """Scan the explicitly selected prefixes."""
    permission_required = PERM_MONITOR
    no_selection_message = gettext_lazy('No prefixes selected. Select one or more prefixes to scan.')

    def process(self, request, prefixes):
        count = 0
        for prefix in prefixes:
            _enqueue_scan(request, prefix)
            count += 1
        messages.info(request, _('Enqueued scan jobs for %(count)d prefix(es).') % {'count': count})


class BulkPrefixDiscoverView(BulkPrefixActionView):
    """Discover new IPs in the explicitly selected prefixes."""
    permission_required = PERM_DISCOVER
    no_selection_message = gettext_lazy('No prefixes selected. Select one or more prefixes to discover.')

    def process(self, request, prefixes):
        count = 0
        for prefix in prefixes:
            error = _check_discovery_target(prefix)
            if error:
                messages.error(request, f'{prefix.prefix}: {error}')
                continue
            _enqueue_discover(request, prefix)
            count += 1
        messages.info(request, _('Enqueued discover jobs for %(count)d prefix(es).') % {'count': count})


class IPPingSingleActionView(PostOnlyActionView):
    """Enqueue a background ping of a single IP address (never pings inside the request)."""
    permission_required = PERM_MONITOR

    def post(self, request, pk):
        from .jobs import SingleIPPingJob

        ip_obj = _restricted_object(IPAddress, request, pk)
        return_url = _safe_return_url(request, ip_obj.get_absolute_url() + 'ping/')
        settings = PluginSettings.load()
        if settings.skip_reserved_ips and ip_obj.status == 'reserved':
            messages.warning(
                request,
                _('%(ip)s has "reserved" status and is skipped during automatic scans. '
                  'Pinging anyway since you requested it.') % {'ip': ip_obj.address.ip},
            )
        # IPAddress does not support job assignment in NetBox, so the target travels in ``data``.
        job = SingleIPPingJob.enqueue(
            data={'ip_address_id': ip_obj.pk}, user=request.user, name=f'Ping: {ip_obj.address.ip}',
        )
        messages.info(
            request,
            format_html(_('Ping {job} enqueued for {ip}. Refresh this page once it completes.'),
                        job=_job_link(job), ip=ip_obj.address.ip),
        )
        return redirect(return_url)


class IPUptimeResetActionView(PostOnlyActionView):
    """Reset uptime statistics for an IP address.

    Creates an UptimeReset audit record (WHO, WHEN, WHY), snapshots the
    current uptime values, and sets PingResult.uptime_reset_at so future
    calculations start fresh. PingHistory records are preserved intact.

    Used when an IP is reassigned to a different device — avoids
    polluting SLA reports with downtime from the previous owner.
    """
    permission_required = PERM_RESET_UPTIME

    def post(self, request, pk):
        from django.utils import timezone

        ip_obj = _restricted_object(IPAddress, request, pk)
        reason = (request.POST.get('reason') or '').strip()

        if len(reason) < 5:
            messages.error(
                request,
                _('A reason of at least 5 characters is required when resetting '
                  'uptime. This is recorded in the audit log.'),
            )
            return redirect(ip_obj.get_absolute_url() + 'ping/')

        ping_result = PingResult.objects.restrict(request.user, 'change').filter(ip_address=ip_obj).first()
        if ping_result is None:
            messages.warning(
                request,
                _('No ping data exists for this IP yet — nothing to reset.'),
            )
            return redirect(ip_obj.get_absolute_url() + 'ping/')

        # Snapshot current values BEFORE reset (for audit trail)
        previous_reset_at = ping_result.uptime_reset_at
        ping_count = PingHistory.objects.filter(ip_address=ip_obj).count()
        snap_24h = ping_result.uptime_24h
        snap_7d = ping_result.uptime_7d
        snap_30d = ping_result.uptime_30d
        snap_all = ping_result.uptime_all_time

        # Create audit record
        UptimeReset.objects.create(
            ip_address=ip_obj,
            reset_by=request.user if request.user.is_authenticated else None,
            reason=reason,
            previous_reset_at=previous_reset_at,
            ping_count_at_reset=ping_count,
            uptime_24h_at_reset=snap_24h,
            uptime_7d_at_reset=snap_7d,
            uptime_30d_at_reset=snap_30d,
            uptime_all_time_at_reset=snap_all,
        )

        # Apply reset to PingResult — NetBoxModel change log captures this
        ping_result.snapshot()
        ping_result.uptime_reset_at = timezone.now()
        ping_result.consecutive_down_count = 0
        ping_result.save()

        messages.success(
            request,
            _('Uptime statistics reset for %(ip)s. '
              'Ping history preserved (%(count)d records). '
              'Logged in audit trail as "%(reason)s".') % {'ip': ip_obj, 'count': ping_count, 'reason': reason[:60]},
        )
        return redirect(ip_obj.get_absolute_url() + 'ping/')


# ─── Settings View ─────────────────────────────────────────────

class PluginSettingsEditView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Settings edit view with DNS + scheduling config (GET: view, POST: change)."""

    def get_permission_required(self):
        if self.request.method == 'POST':
            return PERM_SETTINGS_CHANGE
        return PERM_SETTINGS_VIEW

    def _get_context(self, request, form):
        schedules = PrefixSchedule.objects.select_related('prefix').filter(
            prefix__in=Prefix.objects.restrict(request.user, 'view')
        )
        scan_results = {
            sr.prefix_id: sr
            for sr in SubnetScanResult.objects.restrict(request.user, 'view')
        }
        settings = form.instance
        schedule_data = []
        for sched in schedules:
            sr = scan_results.get(sched.prefix_id)
            schedule_data.append({
                'schedule': sched,
                'scan_result': sr,
                'effective_scan': sched.get_effective_scan_interval(settings),
                'effective_discover': sched.get_effective_discover_interval(settings),
            })
        can_view_jumphosts = request.user.has_perm('netbox_ping.view_sshjumphost')
        return {
            'form': form,
            'settings': settings,
            'schedule_data': schedule_data,
            'jumphosts': SSHJumpHost.objects.all() if can_view_jumphosts else SSHJumpHost.objects.none(),
            'can_change_settings': request.user.has_perms(PERM_SETTINGS_CHANGE),
            'ssh_key_directory_configured': bool(get_plugin_config('netbox_ping', 'ssh_key_directory')),
            'digest_backlog_since': DIGEST_BACKLOG_SINCE,
        }

    def get(self, request):
        settings = PluginSettings.load()
        form = PluginSettingsForm(instance=settings, user=request.user)
        return render(request, 'netbox_ping/settings.html', self._get_context(request, form))

    def post(self, request):
        settings = PluginSettings.load()
        form = PluginSettingsForm(request.POST, instance=settings, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, _('Settings saved.'))
            return redirect('plugins:netbox_ping:settings')
        messages.error(request, _('Settings were not saved. Please correct the errors below.'))
        return render(request, 'netbox_ping/settings.html', self._get_context(request, form))


class PrefixScheduleEditView(PostOnlyActionView):
    """Save per-prefix auto-scan/discover schedule."""
    permission_required = ('netbox_ping.change_prefixschedule',)

    def post(self, request, pk):
        prefix = _restricted_object(Prefix, request, pk)
        schedule = PrefixSchedule.objects.filter(prefix=prefix).first()
        if schedule is None:
            if not request.user.has_perm('netbox_ping.add_prefixschedule'):
                messages.error(request, _('You do not have permission to create a schedule for this prefix.'))
                return redirect(prefix.get_absolute_url() + 'ping/')
            schedule = PrefixSchedule(prefix=prefix)

        form = PrefixScheduleForm(request.POST, instance=schedule, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, _('Schedule saved for %(prefix)s') % {'prefix': prefix.prefix})
        else:
            errors = '; '.join(msg for field in form.errors.values() for msg in field)
            messages.error(request, _('Schedule not saved: %(errors)s') % {'errors': errors})
        return redirect(prefix.get_absolute_url() + 'ping/')


def _email_recipients(plugin_settings):
    raw = (plugin_settings.email_recipients or '').strip()
    return [r.strip() for r in raw.split(',') if r.strip()] if raw else []


def _from_email():
    from django.conf import settings as django_settings
    return (
        getattr(django_settings, 'SERVER_EMAIL', None)
        or getattr(django_settings, 'DEFAULT_FROM_EMAIL', 'netbox@localhost')
    )


class SendTestEmailView(PostOnlyActionView):
    """Send a test digest email to verify SMTP configuration."""
    permission_required = PERM_SETTINGS_CHANGE

    def post(self, request):
        from django.core.mail import send_mail

        from .email import build_test_email

        recipients = _email_recipients(PluginSettings.load())
        if not recipients:
            messages.error(request, _('No email recipients configured.'))
            return redirect('plugins:netbox_ping:settings')

        subject, html_body, text_body = build_test_email()

        try:
            send_mail(
                subject=subject,
                message=text_body,
                from_email=_from_email(),
                recipient_list=recipients,
                html_message=html_body,
                fail_silently=False,
            )
            messages.success(request, _('Test email sent to %(recipients)s.') % {'recipients': ', '.join(recipients)})
        except Exception as e:
            logger.exception('Failed to send netbox-ping test email')
            logger.warning(f'Failed to send test email: {type(e).__name__}: {e}')
            messages.error(
                request,
                _('Failed to send test email (%(error)s). See the server log.') % {'error': type(e).__name__},
            )

        return redirect('plugins:netbox_ping:settings')


# ─── SSH Jumphost CRUD Views ────────────────────────────────────
# The list only shows file *paths* (key_file / known_hosts_file); key contents are never read.

class SSHJumpHostListView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """List all SSH jumphosts."""
    permission_required = ('netbox_ping.view_sshjumphost',)

    def get(self, request):
        jumphosts = SSHJumpHost.objects.all()
        return render(request, 'netbox_ping/sshjumphost_list.html', {'jumphosts': jumphosts})


class SSHJumpHostCreateView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Create a new SSH jumphost."""
    permission_required = ('netbox_ping.add_sshjumphost',)

    def get(self, request):
        form = SSHJumpHostForm(user=request.user)
        return render(request, 'netbox_ping/sshjumphost_edit.html', {'form': form})

    def post(self, request):
        form = SSHJumpHostForm(request.POST, user=request.user)
        if form.is_valid():
            jumphost = form.save()
            messages.success(request, _('SSH Jumphost "%(name)s" created.') % {'name': jumphost.name})
            return redirect('plugins:netbox_ping:sshjumphost_list')
        return render(request, 'netbox_ping/sshjumphost_edit.html', {'form': form})


class SSHJumpHostEditView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Edit an existing SSH jumphost."""
    permission_required = ('netbox_ping.change_sshjumphost',)

    def get(self, request, pk):
        jumphost = get_object_or_404(SSHJumpHost, pk=pk)
        form = SSHJumpHostForm(instance=jumphost, user=request.user)
        return render(request, 'netbox_ping/sshjumphost_edit.html', {'form': form, 'object': jumphost})

    def post(self, request, pk):
        jumphost = get_object_or_404(SSHJumpHost, pk=pk)
        form = SSHJumpHostForm(request.POST, instance=jumphost, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, _('SSH Jumphost "%(name)s" updated.') % {'name': jumphost.name})
            return redirect('plugins:netbox_ping:sshjumphost_list')
        return render(request, 'netbox_ping/sshjumphost_edit.html', {'form': form, 'object': jumphost})


class SSHJumpHostDeleteView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Delete an SSH jumphost. GET renders a read-only confirmation page; POST deletes."""
    permission_required = ('netbox_ping.delete_sshjumphost',)

    def get(self, request, pk):
        jumphost = get_object_or_404(SSHJumpHost, pk=pk)
        used_by_settings = PluginSettings.objects.filter(default_jumphost=jumphost).exists()
        used_by_schedules = PrefixSchedule.objects.filter(custom_jumphost=jumphost).count()
        return render(request, 'netbox_ping/sshjumphost_confirm_delete.html', {
            'object': jumphost,
            'used_by_settings': used_by_settings,
            'used_by_schedules': used_by_schedules,
        })

    def post(self, request, pk):
        jumphost = get_object_or_404(SSHJumpHost, pk=pk)
        name = jumphost.name
        if not may_redirect_probes(request.user, jumphost):
            messages.error(request, _(
                'While Auto-Remove is on, changing how hosts are pinged requires ipam.delete_ipaddress.'
            ))
            return redirect('plugins:netbox_ping:sshjumphost_list')
        jumphost.delete()
        messages.success(request, _('SSH Jumphost "%(name)s" deleted.') % {'name': name})
        return redirect('plugins:netbox_ping:sshjumphost_list')


class SendDigestNowView(PostOnlyActionView):
    """Send a real digest email immediately with the unsent events since the activation boundary."""
    permission_required = PERM_SETTINGS_CHANGE

    def post(self, request):
        from .digest import BUSY, DISABLED, EMPTY, deliver_digest

        if not has_unconstrained_perm(request.user, 'ipam.view_ipaddress'):
            messages.error(request, _('The digest covers all addresses; unrestricted ipam.view_ipaddress is required.'))
            return redirect('plugins:netbox_ping:settings')

        plugin_settings = PluginSettings.load()
        if not plugin_settings.email_notifications_enabled:
            messages.error(request, _('Enable email notifications before sending a digest.'))
            return redirect('plugins:netbox_ping:settings')
        recipients = _email_recipients(plugin_settings)
        if not recipients:
            messages.error(request, _('No email recipients configured.'))
            return redirect('plugins:netbox_ping:settings')

        try:
            result = deliver_digest(recipients, _from_email(), send_empty=False)
        except Exception as e:
            logger.exception('Failed to send netbox-ping digest email')
            messages.error(
                request, _('Failed to send digest (%(error)s). See the server log.') % {'error': type(e).__name__},
            )
            return redirect('plugins:netbox_ping:settings')

        if result.status == DISABLED:
            messages.error(request, _('Enable email notifications before sending a digest.'))
        elif result.status == BUSY:
            messages.warning(request, _('Another digest delivery is already in progress.'))
        elif result.status == EMPTY:
            messages.warning(request, _('No unsent events or high-utilization prefixes to report.'))
        else:
            messages.success(
                request,
                _('Digest sent to %(recipients)s — %(events)d event(s), %(high_util)d high-util prefix(es).') % {
                    'recipients': ', '.join(recipients), 'events': result.events, 'high_util': result.high_util,
                }
            )
        return redirect('plugins:netbox_ping:settings')


# ─── Audit Reports ──────────────────────────────────────────────

class AuditReportView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Unified audit report page — date-filtered data with CSV/PDF export.

    Supports 4 report types via ?report= query param:
      - sla          (SLA / Uptime Summary)
      - incidents    (Incident Log)
      - resets       (Uptime Reset Audit)
      - coverage     (DNS Changes + Prefix Coverage)

    Export modes via ?export= query param:
      - csv — download CSV file
      - pdf — render print-friendly template with auto-print JS

    Rows are limited to IP addresses / prefixes the requesting user may view.
    """
    permission_required = ('netbox_ping.view_pinghistory',)

    def get(self, request):
        from datetime import date, timedelta

        import tablib
        from django.http import HttpResponse
        from django.utils import timezone as tz
        from tenancy.models import Tenant

        from .forms import AuditReportFilterForm
        from .reports import REPORT_REGISTRY

        report_key = request.GET.get('report', 'sla')
        if report_key not in REPORT_REGISTRY:
            report_key = 'sla'
        report = REPORT_REGISTRY[report_key]

        # Filter form — prefill from GET, default range = last 30 days
        form_data = request.GET.copy()
        if not form_data.get('start_date'):
            form_data['start_date'] = (date.today() - timedelta(days=30)).isoformat()
        if not form_data.get('end_date'):
            form_data['end_date'] = date.today().isoformat()
        form = AuditReportFilterForm(form_data)
        form.fields['tenant_id'].queryset = Tenant.objects.restrict(request.user, 'view')

        filters = {}
        if form.is_valid():
            cd = form.cleaned_data
            if cd.get('start_date'):
                filters['start'] = tz.make_aware(
                    tz.datetime.combine(cd['start_date'], tz.datetime.min.time()),
                )
            if cd.get('end_date'):
                filters['end'] = tz.make_aware(
                    tz.datetime.combine(cd['end_date'], tz.datetime.max.time()),
                )
            if cd.get('ip_address'):
                filters['ip_address'] = cd['ip_address']
            if cd.get('tenant_id'):
                filters['tenant_id'] = cd['tenant_id'].pk if hasattr(cd['tenant_id'], 'pk') else cd['tenant_id']

        rows = report.get_queryset(filters, user=request.user)
        serialized = [report.row(r) for r in rows]

        export = request.GET.get('export')

        # ─── CSV export ───
        if export == 'csv':
            ds = tablib.Dataset(headers=report.header_labels())
            for r in serialized:
                ds.append([r[k] for k in report.field_keys()])
            response = HttpResponse(ds.csv, content_type='text/csv')
            start_s = str(filters.get('start', ''))[:10] or 'all'
            end_s = str(filters.get('end', ''))[:10] or 'now'
            fname = f'netbox-ping-{report.key}-{start_s}-to-{end_s}.csv'.replace(' ', '_')
            response['Content-Disposition'] = f'attachment; filename="{fname}"'
            return response

        # ─── PDF export (print-friendly template + auto-print JS) ───
        if export == 'pdf':
            return render(request, 'netbox_ping/audit_report_print.html', {
                'report': report,
                'rows': serialized,
                'filters': filters,
                'form_data': dict(form_data.items()),
                'auto_print': True,
                'row_count': len(serialized),
            })

        # ─── Normal HTML view ───
        return render(request, 'netbox_ping/audit_report.html', {
            'form': form,
            'report': report,
            'report_key': report_key,
            'all_reports': REPORT_REGISTRY,
            'rows': serialized,
            'filters': filters,
            'form_data': dict(form_data.items()),
            'row_count': len(serialized),
        })
