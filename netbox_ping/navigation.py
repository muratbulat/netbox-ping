from django.utils.translation import gettext_lazy as _
from netbox.plugins import PluginMenu, PluginMenuItem

menu = PluginMenu(
    label='Ping',
    groups=(
        (_('Results'), (
            PluginMenuItem(
                link='plugins:netbox_ping:pingresult_list',
                link_text=_('Ping Results'),
                permissions=('netbox_ping.view_pingresult',),
            ),
            PluginMenuItem(
                link='plugins:netbox_ping:pinghistory_list',
                link_text=_('Ping History'),
                permissions=('netbox_ping.view_pinghistory',),
            ),
            PluginMenuItem(
                link='plugins:netbox_ping:subnetscanresult_list',
                link_text=_('Scan Results'),
                permissions=('netbox_ping.view_subnetscanresult',),
            ),
        )),
        (_('Reports'), (
            PluginMenuItem(
                link='plugins:netbox_ping:audit_report',
                link_text=_('Audit Reports'),
                permissions=('netbox_ping.view_pinghistory',),
            ),
        )),
        (_('Configuration'), (
            PluginMenuItem(
                link='plugins:netbox_ping:settings',
                link_text=_('Settings'),
                permissions=('netbox_ping.view_pluginsettings',),
            ),
            PluginMenuItem(
                link='plugins:netbox_ping:sshjumphost_list',
                link_text=_('SSH Jumphosts'),
                permissions=('netbox_ping.view_sshjumphost',),
            ),
        )),
    ),
    icon_class='mdi mdi-lan-check',
)
