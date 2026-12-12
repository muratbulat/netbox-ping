from netbox.plugins import PluginTemplateExtension

from .models import PingResult, SubnetScanResult

# Permission boundaries mirror netbox_ping.views (kept local to avoid importing views here).
PERM_VIEW_RESULT = 'netbox_ping.view_pingresult'
PERM_MONITOR = ('netbox_ping.add_pinghistory',)
PERM_DISCOVER = ('netbox_ping.add_pingresult', 'ipam.add_ipaddress')


def _user(context):
    return context['request'].user


class PrefixPingExtension(PluginTemplateExtension):
    """Inject Ping/Discover buttons onto Prefix detail and list pages.

    All buttons submit POST forms carrying a CSRF token; they are only rendered
    for users holding the corresponding permission.
    """
    models = ['ipam.prefix']

    def buttons(self):
        user = _user(self.context)
        can_monitor = user.has_perms(PERM_MONITOR)
        can_discover = user.has_perms(PERM_DISCOVER)
        if not (can_monitor or can_discover):
            return ''
        return self.render(
            'netbox_ping/inc/prefix_buttons.html',
            extra_context={'can_monitor': can_monitor, 'can_discover': can_discover},
        )

    def list_buttons(self):
        user = _user(self.context)
        can_monitor = user.has_perms(PERM_MONITOR)
        can_discover = user.has_perms(PERM_DISCOVER)
        if not (can_monitor or can_discover):
            return ''
        return self.render(
            'netbox_ping/inc/prefix_list_buttons.html',
            extra_context={'can_monitor': can_monitor, 'can_discover': can_discover},
        )

    def right_page(self):
        user = _user(self.context)
        if not user.has_perm('netbox_ping.view_subnetscanresult'):
            return ''
        prefix = self.context['object']
        scan_result = SubnetScanResult.objects.restrict(user, 'view').filter(prefix=prefix).first()
        return self.render(
            'netbox_ping/inc/prefix_scan_panel.html',
            extra_context={'scan_result': scan_result},
        )


class IPAddressPingExtension(PluginTemplateExtension):
    """Inject a ping status panel onto IPAddress detail pages."""
    models = ['ipam.ipaddress']

    def right_page(self):
        user = _user(self.context)
        if not user.has_perm(PERM_VIEW_RESULT):
            return ''
        ip = self.context['object']
        ping_result = PingResult.objects.restrict(user, 'view').filter(ip_address=ip).first()

        uptime_pct = None
        uptime_color = 'secondary'
        uptime_up = 0
        uptime_total = 0
        if ping_result:
            stats = ping_result.uptime_percentage(hours=None)  # all-time
            if stats:
                uptime_pct = stats['percentage']
                uptime_up = stats['up']
                uptime_total = stats['total']
                uptime_color = ping_result.uptime_color(uptime_pct)

        return self.render(
            'netbox_ping/inc/ipaddress_ping_panel.html',
            extra_context={
                'ping_result': ping_result,
                'uptime_pct': uptime_pct,
                'uptime_up': uptime_up,
                'uptime_total': uptime_total,
                'uptime_color': uptime_color,
            },
        )

    def buttons(self):
        if not _user(self.context).has_perms(PERM_MONITOR):
            return ''
        return self.render('netbox_ping/inc/ip_ping_button.html')


template_extensions = [PrefixPingExtension, IPAddressPingExtension]
