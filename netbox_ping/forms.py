from django import forms
from django.utils.translation import gettext, gettext_lazy as _, pgettext_lazy
from tenancy.models import Tenant
from netbox.plugins import get_plugin_config
from netbox.forms import NetBoxModelForm, NetBoxModelFilterSetForm
from utilities.forms.fields import DynamicModelChoiceField
from utilities.forms.rendering import FieldSet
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

    include_backlog = forms.BooleanField(
        required=False,
        label=_('Also send the unsent historical events'),
    )

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        since = self.instance.email_digest_since
        older = ScanEvent.objects.filter(digest_sent=False)
        if since is not None:
            older = older.filter(created_at__lt=since)
        self.fields['include_backlog'].help_text = gettext(
            'By default only events recorded after email notifications are switched on are sent. '
            'Unsent events older than that: %(count)d'
        ) % {'count': older.count()}

    def _turned_on(self, name):
        return name in self.changed_data and bool(self.cleaned_data.get(name))

    def clean(self):
        super().clean()  # NetBoxModelForm.clean() returns None
        cleaned = self.cleaned_data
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
