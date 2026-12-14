from django import forms
from django.utils.translation import gettext, gettext_lazy as _, pgettext_lazy
from tenancy.models import Tenant
from netbox.plugins import get_plugin_config
from netbox.forms import NetBoxModelForm, NetBoxModelFilterSetForm
from utilities.forms.fields import DynamicModelChoiceField
from utilities.forms.rendering import FieldSet
from . import runtime
from .ssh import SSHConfigurationError, _check_key_directory
from .utils import has_unconstrained_perm
from .models import PingResult, PingHistory, SubnetScanResult, PluginSettings, PrefixSchedule, SSHJumpHost, ScanEvent


class PingResultFilterForm(NetBoxModelFilterSetForm):
    """Filter form for PingResult list view."""

    model = PingResult
    fieldsets = (
        FieldSet('q', 'filter_id'),
        FieldSet('is_reachable', 'is_stale', 'is_new', name=_('Status')),
    )
    is_reachable = forms.NullBooleanField(
        required=False,
        label=_('Reachable'),
        widget=forms.Select(choices=[
            ('', '---------'),
            ('true', _('Yes')),
            ('false', _('No')),
        ]),
    )
    is_stale = forms.NullBooleanField(
        required=False,
        label=pgettext_lazy('ping status', 'Stale'),
        widget=forms.Select(choices=[
            ('', '---------'),
            ('true', _('Yes')),
            ('false', _('No')),
        ]),
    )
    is_new = forms.NullBooleanField(
        required=False,
        label=_('New'),
        widget=forms.Select(choices=[
            ('', '---------'),
            ('true', _('Yes')),
            ('false', _('No')),
        ]),
    )


class PingHistoryFilterForm(NetBoxModelFilterSetForm):
    """Filter form for PingHistory list view."""

    model = PingHistory
    fieldsets = (
        FieldSet('q', 'filter_id'),
        FieldSet('is_reachable', name=_('Status')),
    )
    is_reachable = forms.NullBooleanField(
        required=False,
        label=_('Reachable'),
        widget=forms.Select(choices=[
            ('', '---------'),
            ('true', _('Yes')),
            ('false', _('No')),
        ]),
    )


class SubnetScanResultFilterForm(NetBoxModelFilterSetForm):
    """Filter form for SubnetScanResult list view."""

    model = SubnetScanResult
    fieldsets = (
        FieldSet('q', 'filter_id'),
    )


def may_redirect_probes(user, jumphost):
    """
    With auto-remove on, changing or removing a jumphost that is in use decides which hosts look down, and so what
    gets deleted: that needs permission to delete IP addresses.
    """
    settings = PluginSettings.load()
    if not settings.stale_remove_enabled:
        return True
    in_use = (
        settings.default_jumphost_id == jumphost.pk
        or PrefixSchedule.objects.filter(custom_jumphost_id=jumphost.pk).exists()
    )
    return not in_use or (user is not None and has_unconstrained_perm(user, 'ipam.delete_ipaddress'))


class SSHJumpHostForm(forms.ModelForm):
    """
    Form for creating/editing an SSH Jumphost.

    The private key path decides which credential the worker offers to which host. With
    ``ssh_key_directory`` configured, new key paths must be inside it; without it, only superusers may set or
    change key and known_hosts paths. Existing jumphosts keep working until their paths are changed.
    """

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean(self):
        cleaned = super().clean()
        self._check_probe_change()
        changed = {'key_file', 'known_hosts_file'} & set(self.changed_data)
        if not changed:
            return cleaned
        directory = get_plugin_config('netbox_ping', 'ssh_key_directory')
        if directory:
            for name in changed:
                if not cleaned.get(name):
                    continue
                try:
                    _check_key_directory(cleaned.get(name))
                except SSHConfigurationError:
                    self.add_error(name, _('This file must be inside the configured ssh_key_directory.'))
        elif self.user is None or not self.user.is_superuser:
            for name in changed:
                self.add_error(name, _(
                    'Only a superuser may set this path unless ssh_key_directory is configured.'
                ))
        return cleaned

    def _check_probe_change(self):
        """With auto-remove on, redirecting a jumphost that is in use decides what gets deleted."""
        if not (self.instance.pk and {'host', 'port', 'username', 'key_file', 'known_hosts_file'} & set(self.changed_data)):
            return
        if not may_redirect_probes(self.user, self.instance):
            self.add_error(None, _(
                'While Auto-Remove is on, changing how hosts are pinged requires ipam.delete_ipaddress.'
            ))

    class Meta:
        model = SSHJumpHost
        fields = ('name', 'host', 'port', 'username', 'key_file', 'known_hosts_file', 'description')
        # These model fields have no verbose_name (adding one would require a migration).
        labels = {
            'name': _('Name'),
            'host': pgettext_lazy('SSH jumphost', 'Host'),
            'port': pgettext_lazy('TCP port', 'Port'),
            'username': _('Username'),
            'key_file': _('Key file'),
            'known_hosts_file': _('Known hosts file'),
            'description': _('Description'),
        }
        widgets = {
            'description': forms.Textarea(attrs={'rows': 2}),
        }


class PluginSettingsForm(NetBoxModelForm):
    """Form for editing DNS + scheduling + email settings.

    Enabling stale auto-remove (which deletes IPAddress objects) requires an explicit
    confirmation and the ipam.delete_ipaddress permission held by the submitting user.
    """

    confirm_stale_remove = forms.BooleanField(
        required=False,
        label=_('I understand that auto-remove permanently deletes IP addresses'),
        help_text=_('Required when enabling Auto-Remove. You must also hold the ipam.delete_ipaddress permission.'),
    )

    include_backlog = forms.BooleanField(required=False)

    max_discovery_targets = forms.IntegerField(
        required=False,
        min_value=1,
        max_value=runtime.HARD_MAX_DISCOVERY_TARGETS,
        label=_('Maximum discovery targets'),
    )
    ssh_max_sessions = forms.IntegerField(
        required=False,
        min_value=1,
        max_value=runtime.MAX_SSH_SESSIONS_OVERRIDE,
        label=_('Maximum SSH sessions'),
    )
    housekeeping_enabled = forms.TypedChoiceField(
        required=False,
        coerce=lambda value: value == 'True',
        empty_value=None,
        label=_('Enable housekeeping'),
    )
    confirm_housekeeping = forms.BooleanField(
        required=False,
        label=_('I understand that housekeeping permanently deletes old records'),
    )

    #: Overrides of PLUGINS_CONFIG; only superusers may change them.
    RUNTIME_FIELDS = ('max_discovery_targets', 'ssh_max_sessions', 'housekeeping_enabled')

    #: Short clarifications, shown only where the label is not enough.
    TOOLTIPS = {
        'stale_remove_enabled': _('Permanently deletes IP addresses from NetBox'),
        'max_prefix_size': _('Scheduled jobs skip prefixes larger than this (24 = /24 and smaller)'),
        'discover_inherit_vrf_from_prefix': _('Create discovered addresses in the VRF of their prefix'),
        'ping_count': _('ICMP packets sent to each host'),
        'ping_concurrency': _('Simultaneous pings per scan job'),
        'skip_reserved_ips': _('Addresses with status "reserved" are reported as skipped'),
        'max_discovery_targets': _('Leave empty to use PLUGINS_CONFIG'),
        'ssh_max_sessions': _('Keep below the sshd MaxSessions value. Leave empty to use PLUGINS_CONFIG'),
        'dns_preserve_if_alive': _('Keep the DNS name of a reachable host when the lookup fails'),
        'ping_history_max_records': _('0 = unlimited. Applied only by housekeeping'),
        'new_ip_days_threshold': _('0 = disabled. Badges expire only with housekeeping'),
        'housekeeping_enabled': _(
            'Daily: trims ping history, deletes scan events older than 7 days and expires "New" badges'
        ),
        'stale_scans_threshold': _('Consecutive failed scans. 0 = ignore'),
        'stale_days_threshold': _('Days since last seen. 0 = ignore'),
        'email_utilization_threshold': _('Report prefixes at or above this utilization. 0 = disabled'),
    }

    #: Field labels in sentence case (model verbose names are kept to avoid a migration).
    LABELS = {
        'auto_scan_enabled': _('Scan existing IPs'),
        'auto_scan_interval': _('Scan interval'),
        'auto_discover_enabled': _('Discover new IPs'),
        'auto_discover_interval': _('Discovery interval'),
        'max_prefix_size': _('Minimum prefix length'),
        'discover_inherit_vrf_from_prefix': _('Inherit VRF from prefix'),
        'ping_concurrency': _('Concurrent pings'),
        'ping_timeout': _('Ping timeout (seconds)'),
        'ping_count': _('Ping count'),
        'skip_reserved_ips': _('Skip reserved IPs'),
        'ssh_jumphost_enabled': _('Use SSH jump host'),
        'default_jumphost': _('Default jump host'),
        'ssh_fallback_to_local': _('Fall back to local ping'),
        'perform_dns_lookup': _('Perform DNS lookups'),
        'dns_server1': _('Primary DNS server'),
        'dns_server2': _('Secondary DNS server'),
        'dns_server3': _('Tertiary DNS server'),
        'dns_sync_to_netbox': _('Sync DNS names to NetBox'),
        'dns_clear_on_missing': _('Clear missing DNS names'),
        'dns_preserve_if_alive': _('Keep DNS names of reachable hosts'),
        'ping_history_max_records': _('Maximum ping history records'),
        'new_ip_days_threshold': _('"New" badge duration (days)'),
        'stale_enabled': _('Tag stale IPs'),
        'stale_scans_threshold': _('Failed scans threshold'),
        'stale_days_threshold': _('Offline days threshold'),
        'stale_remove_enabled': _('Remove stale IPs'),
        'stale_remove_days': _('Remove after (days)'),
        'email_notifications_enabled': _('Send email digests'),
        'email_recipients': _('Recipients'),
        'email_digest_interval': _('Digest interval'),
        'email_include_details': _('Include details'),
        'email_on_change_only': _('Send only on changes'),
        'email_utilization_threshold': _('Utilization alert (%)'),
        'sla_excellent_threshold': _('Excellent (%)'),
        'sla_good_threshold': _('Good (%)'),
        'sla_warning_threshold': _('Warning (%)'),
    }

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        since = self.instance.email_digest_since
        older = ScanEvent.objects.filter(digest_sent=False)
        if since is not None:
            older = older.filter(created_at__lt=since)
        self.backlog_count = older.count()
        self.fields['include_backlog'].label = gettext('Also send unsent historical events (%(count)d)') % {
            'count': self.backlog_count,
        }
        self._init_runtime_fields()
        for name, label in self.LABELS.items():
            self.fields[name].label = label
        for name, field in self.fields.items():
            field.tooltip = self.TOOLTIPS.get(name)
            kind = getattr(field.widget, 'input_type', None)
            css = {'checkbox': 'form-check-input', 'select': 'form-select'}.get(kind, 'form-control')
            classes = field.widget.attrs.get('class', '').split()
            field.widget.attrs['class'] = ' '.join(dict.fromkeys([*classes, css]))
            if kind == 'checkbox':
                field.widget.attrs['class'] += ' m-0 flex-shrink-0'

    def _init_runtime_fields(self):
        inherited_housekeeping = runtime.inherited_housekeeping_enabled()
        self.inherited_housekeeping = inherited_housekeeping
        # State before this submission (validation overwrites the instance): a confirmation is only asked for
        # when something is being switched on.
        stored = self.instance.housekeeping_enabled
        self.housekeeping_was_on = inherited_housekeeping if stored is None else stored
        self.stale_remove_was_on = self.instance.stale_remove_enabled
        self.fields['housekeeping_enabled'].choices = [
            ('', gettext('Inherit (enabled)') if inherited_housekeeping else gettext('Inherit (disabled)')),
            ('True', gettext('Enabled')),
            ('False', gettext('Disabled')),
        ]
        self.initial['housekeeping_enabled'] = '' if stored is None else str(stored)
        for name, inherited in (
            ('max_discovery_targets', runtime.inherited_max_discovery_targets()),
            ('ssh_max_sessions', runtime.inherited_ssh_max_sessions()),
        ):
            self.fields[name].widget.attrs['placeholder'] = gettext('Inherited: %(value)s') % {'value': inherited}
        if not (self.user is not None and self.user.is_superuser):
            for name in self.RUNTIME_FIELDS:
                self.fields[name].disabled = True

    def _clean_runtime_fields(self, cleaned):
        # A request that omits an override must not clear it.
        for name in self.RUNTIME_FIELDS:
            if self.add_prefix(name) not in self.data:
                cleaned[name] = getattr(self.instance, name)
        inherited = runtime.inherited_housekeeping_enabled()
        before = self.instance.housekeeping_enabled
        after = cleaned.get('housekeeping_enabled')
        enabling = (inherited if after is None else after) and not (inherited if before is None else before)
        if enabling and not cleaned.get('confirm_housekeeping'):
            self.add_error('confirm_housekeeping', _('Confirm that housekeeping permanently deletes old records.'))

    def _turned_on(self, name):
        return name in self.changed_data and bool(self.cleaned_data.get(name))

    def clean(self):
        super().clean()  # NetBoxModelForm.clean() returns None
        cleaned = self.cleaned_data
        self._clean_runtime_fields(cleaned)
        enabling = cleaned.get('stale_remove_enabled') and not self.instance.stale_remove_enabled
        stale_changed = any(name.startswith('stale_') for name in self.changed_data)
        if enabling or (cleaned.get('stale_remove_enabled') and stale_changed):
            if self.user is None or not has_unconstrained_perm(self.user, 'ipam.delete_ipaddress'):
                self.add_error(
                    'stale_remove_enabled',
                    _('Enabling or changing Auto-Remove requires the unrestricted ipam.delete_ipaddress permission.'),
                )
        probe_fields = {'ssh_jumphost_enabled', 'default_jumphost', 'ssh_fallback_to_local', 'ping_count', 'ping_timeout',
                        'ping_concurrency'}
        if self.instance.stale_remove_enabled and probe_fields & set(self.changed_data) and not (
            self.user is not None and has_unconstrained_perm(self.user, 'ipam.delete_ipaddress')
        ):
            self.add_error(None, _(
                'While Auto-Remove is on, changing how hosts are pinged requires ipam.delete_ipaddress.'
            ))
        if enabling and not cleaned.get('confirm_stale_remove'):
            self.add_error('confirm_stale_remove', _('Confirm that auto-remove permanently deletes IP addresses.'))
        removing = self.instance.stale_remove_enabled
        widened_scan = removing and (
            (cleaned.get('auto_scan_enabled') and not self.instance.auto_scan_enabled)
            or ('max_prefix_size' in self.changed_data
                and cleaned.get('max_prefix_size', 0) < self.initial.get('max_prefix_size', 0))
        )
        for field, perm, widened in (
            ('auto_discover_enabled', 'ipam.add_ipaddress', self._turned_on('auto_discover_enabled')),
            ('dns_sync_to_netbox', 'ipam.change_ipaddress', self._turned_on('dns_sync_to_netbox')),
            ('dns_clear_on_missing', 'ipam.change_ipaddress', self._turned_on('dns_clear_on_missing')),
            ('auto_scan_enabled', 'ipam.delete_ipaddress', widened_scan),
        ):
            if widened and not (self.user is not None and has_unconstrained_perm(self.user, perm)):
                self.add_error(field, _('This change requires the unrestricted %(perm)s permission.') % {'perm': perm})
        # The digest contains addresses and DNS names of the whole instance.
        if 'email_recipients' in self.changed_data and not (
            self.user is not None and has_unconstrained_perm(self.user, 'ipam.view_ipaddress')
        ):
            self.add_error('email_recipients', _('Changing recipients requires unrestricted ipam.view_ipaddress.'))
        if cleaned.get('include_backlog'):
            if not cleaned.get('email_notifications_enabled'):
                self.add_error('include_backlog', _('Enable email notifications to send historical events.'))
            elif not (self.user is not None and has_unconstrained_perm(self.user, 'ipam.view_ipaddress')):
                self.add_error('include_backlog', _('Sending historical events requires unrestricted ipam.view_ipaddress.'))
            else:
                self.instance.include_backlog = True
        return cleaned

    class Meta:
        model = PluginSettings
        fields = (
            'dns_server1', 'dns_server2', 'dns_server3', 'perform_dns_lookup',
            'dns_sync_to_netbox', 'dns_clear_on_missing', 'dns_preserve_if_alive',
            'auto_scan_enabled', 'auto_scan_interval',
            'auto_discover_enabled', 'auto_discover_interval',
            'max_prefix_size', 'ping_history_max_records',
            'ping_concurrency', 'ping_timeout', 'ping_count', 'skip_reserved_ips',
            'stale_enabled', 'stale_scans_threshold', 'stale_days_threshold',
            'stale_remove_enabled', 'stale_remove_days',
            'ssh_jumphost_enabled', 'default_jumphost', 'ssh_fallback_to_local',
            'new_ip_days_threshold',
            'email_notifications_enabled', 'email_recipients',
            'email_digest_interval', 'email_include_details',
            'email_utilization_threshold', 'email_on_change_only',
            'sla_excellent_threshold', 'sla_good_threshold', 'sla_warning_threshold',
            'discover_inherit_vrf_from_prefix',
            'max_discovery_targets', 'ssh_max_sessions', 'housekeeping_enabled',
        )
        widgets = {
            'email_recipients': forms.Textarea(attrs={
                'rows': 3,
                'placeholder': 'admin@example.com, noc@example.com',
            }),
        }


class PrefixScheduleForm(forms.ModelForm):
    """
    Form for per-prefix schedule overrides. The resulting jobs run as the system actor, so the person who
    configures them needs the permissions the jobs exercise.
    """

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        if user is not None and not user.has_perm('netbox_ping.view_sshjumphost'):
            jumphosts = self.fields['custom_jumphost']
            jumphosts.queryset = jumphosts.queryset.filter(pk=self.instance.custom_jumphost_id)
        self._global = PluginSettings.load()
        self._was_scanning = self.instance.is_scan_enabled(self._global)
        self._was_discovering = self.instance.is_discover_enabled(self._global)
        self._old_stale_mode = self.instance.stale_mode if self.instance.pk else None

    def clean(self):
        cleaned = super().clean()
        if self.user is None:
            return cleaned
        planned = PrefixSchedule(
            scan_mode=cleaned.get('scan_mode') or 'follow_global',
            discover_mode=cleaned.get('discover_mode') or 'follow_global',
        )
        if planned.is_discover_enabled(self._global) and not self._was_discovering and not (
            self.user.has_perm('netbox_ping.add_pingresult')
            and has_unconstrained_perm(self.user, 'ipam.add_ipaddress')
        ):
            self.add_error('discover_mode', _('Enabling discovery requires add_pingresult and ipam.add_ipaddress.'))
        if planned.is_scan_enabled(self._global) and not self._was_scanning:
            # Scheduled scans run as the system actor and may rewrite DNS names or remove stale addresses
            needed = []
            if self._global.dns_sync_to_netbox:
                needed.append('ipam.change_ipaddress')
            if self._global.stale_remove_enabled and cleaned.get('stale_mode') != 'exclude':
                needed.append('ipam.delete_ipaddress')
            if not self.user.has_perm('netbox_ping.add_pinghistory') or not all(
                has_unconstrained_perm(self.user, perm) for perm in needed
            ):
                self.add_error('scan_mode', _(
                    'Enabling scheduled scans requires add_pinghistory and the unrestricted IPAM permissions '
                    'that the scan will use.'
                ))
        if self._global.stale_remove_enabled and {'ping_mode', 'custom_jumphost'} & set(self.changed_data) and not (
            has_unconstrained_perm(self.user, 'ipam.delete_ipaddress')
        ):
            self.add_error('ping_mode', _(
                'While Auto-Remove is on, changing how hosts are pinged requires ipam.delete_ipaddress.'
            ))
        if self._old_stale_mode == 'exclude' and cleaned.get('stale_mode') != 'exclude' and not (
            has_unconstrained_perm(self.user, 'ipam.delete_ipaddress')
        ):
            self.add_error('stale_mode', _('Removing a stale exclusion requires ipam.delete_ipaddress.'))
        return cleaned

    class Meta:
        model = PrefixSchedule
        fields = (
            'scan_mode', 'scan_interval',
            'discover_mode', 'discover_interval',
            'stale_mode',
            'ping_mode', 'custom_jumphost',
        )


class AuditReportFilterForm(forms.Form):
    """Shared filter form for audit reports (all report types)."""

    start_date = forms.DateField(
        required=False,
        label=_('Start Date'),
        widget=forms.DateInput(attrs={'type': 'date', 'class': 'form-control'}),
    )
    end_date = forms.DateField(
        required=False,
        label=_('End Date'),
        widget=forms.DateInput(attrs={'type': 'date', 'class': 'form-control'}),
    )
    ip_address = forms.CharField(
        required=False,
        label=_('IP Address / CIDR'),
        widget=forms.TextInput(attrs={
            'placeholder': _('e.g. 10.0.0.5 or 10.0.0.0/24'),
            'class': 'form-control',
        }),
        help_text=_('Single IP matches host; CIDR matches all IPs within the network.'),
    )
    tenant_id = DynamicModelChoiceField(
        queryset=Tenant.objects.all(),
        required=False,
        label=_('Tenant'),
    )
