from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.translation import gettext as _
from ipam.models import IPAddress, Prefix
from netbox.api.authentication import TokenPermissions
from netbox.api.viewsets import NetBoxModelViewSet
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import MethodNotAllowed
from rest_framework.response import Response

from ..filtersets import (
    PingHistoryFilterSet,
    PingResultFilterSet,
    SubnetScanResultFilterSet,
)
from ..models import PingHistory, PingResult, SubnetScanResult, UptimeReset
from .serializers import (
    PingHistorySerializer,
    PingResultSerializer,
    SubnetScanResultSerializer,
    UptimeResetSerializer,
)


class ReadDeleteModelViewSet(NetBoxModelViewSet):
    """Monitoring data is produced by background jobs: the API is read + delete only.

    Create and update are rejected (405) so API clients cannot fabricate ping/SLA data.
    NetBoxModelViewSet restricts the queryset per request action (object permissions).
    """
    http_method_names = ('get', 'head', 'options', 'delete')

    def create(self, request, *args, **kwargs):
        raise MethodNotAllowed(request.method)


class ChangePermissionOnPost(TokenPermissions):
    """Map POST to the model ``change`` permission (for state-changing detail actions)."""
    perms_map = {**TokenPermissions.perms_map, 'POST': ['%(app_label)s.change_%(model_name)s']}


class VisibleIPMixin:
    """Hide rows whose IPAddress the user may not view."""

    def get_queryset(self):
        return super().get_queryset().filter(
            ip_address__in=IPAddress.objects.restrict(self.request.user, 'view')
        )


class VisiblePrefixMixin:
    """Hide rows whose Prefix the user may not view."""

    def get_queryset(self):
        return super().get_queryset().filter(prefix__in=Prefix.objects.restrict(self.request.user, 'view'))


class PingResultViewSet(VisibleIPMixin, ReadDeleteModelViewSet):
    queryset = PingResult.objects.select_related('ip_address')
    serializer_class = PingResultSerializer
    filterset_class = PingResultFilterSet
    # POST is only routed to the reset-uptime action; list POST (create) is rejected in create().
    http_method_names = ('get', 'head', 'options', 'delete', 'post')

    @action(
        detail=True, methods=['post'], url_path='reset-uptime',
        permission_classes=[ChangePermissionOnPost],
    )
    def reset_uptime(self, request, pk=None):
        """Reset uptime statistics for this PingResult.

        Requires a non-empty 'reason' in the POST body (min 5 chars).
        Creates an UptimeReset audit record and updates uptime_reset_at.
        Does NOT delete PingHistory — audit trail is preserved.

        Permission: netbox_ping.change_pingresult
        """
        if not request.user.has_perm('netbox_ping.change_pingresult'):
            return Response(
                {'detail': _('You do not have permission to reset uptime.')},
                status=status.HTTP_403_FORBIDDEN,
            )

        # Object-level check against the *change* constraints (initial() restricted to 'add' for POST).
        ping_result = get_object_or_404(
            PingResult.objects.restrict(request.user, 'change').filter(
                ip_address__in=IPAddress.objects.restrict(request.user, 'view'),
            ),
            pk=pk,
        )
        reason = (request.data.get('reason') or '').strip()

        if len(reason) < 5:
            return Response(
                {'reason': _('Reason must be at least 5 characters (required for audit).')},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Snapshot current state
        ping_count = PingHistory.objects.filter(
            ip_address=ping_result.ip_address,
        ).count()

        reset_record = UptimeReset.objects.create(
            ip_address=ping_result.ip_address,
            reset_by=request.user if request.user.is_authenticated else None,
            reason=reason,
            previous_reset_at=ping_result.uptime_reset_at,
            ping_count_at_reset=ping_count,
            uptime_24h_at_reset=ping_result.uptime_24h,
            uptime_7d_at_reset=ping_result.uptime_7d,
            uptime_30d_at_reset=ping_result.uptime_30d,
            uptime_all_time_at_reset=ping_result.uptime_all_time,
        )

        # Apply reset (NetBox change log captures this automatically)
        ping_result.snapshot()
        ping_result.uptime_reset_at = timezone.now()
        ping_result.consecutive_down_count = 0
        ping_result.save()

        return Response(
            {
                'detail': _('Uptime statistics reset.'),
                'reset_id': reset_record.pk,
                'reset_at': reset_record.reset_at,
                'ping_count_preserved': ping_count,
                'snapshot': {
                    'uptime_24h_at_reset': reset_record.uptime_24h_at_reset,
                    'uptime_7d_at_reset': reset_record.uptime_7d_at_reset,
                    'uptime_30d_at_reset': reset_record.uptime_30d_at_reset,
                    'uptime_all_time_at_reset': reset_record.uptime_all_time_at_reset,
                },
            },
            status=status.HTTP_200_OK,
        )


class PingHistoryViewSet(VisibleIPMixin, ReadDeleteModelViewSet):
    queryset = PingHistory.objects.select_related('ip_address')
    serializer_class = PingHistorySerializer
    filterset_class = PingHistoryFilterSet


class SubnetScanResultViewSet(VisiblePrefixMixin, ReadDeleteModelViewSet):
    queryset = SubnetScanResult.objects.select_related('prefix')
    serializer_class = SubnetScanResultSerializer
    filterset_class = SubnetScanResultFilterSet


class UptimeResetViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet,
):
    """Read-only audit log of uptime resets — for compliance reporting."""
    queryset = UptimeReset.objects.select_related('ip_address', 'reset_by')
    serializer_class = UptimeResetSerializer
    filterset_fields = ['ip_address', 'reset_by']

    def get_queryset(self):
        # UptimeReset is a plain model (no RestrictedQuerySet): limit to IPs the user may view.
        return super().get_queryset().filter(
            ip_address__in=IPAddress.objects.restrict(self.request.user, 'view'),
        )
