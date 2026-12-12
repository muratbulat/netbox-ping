"""
Ping, DNS and persistence engine for netbox-ping.

Public entry points (imported by views, jobs and tests):

* :func:`ping_host`, :func:`resolve_dns`, :func:`resolve_dns_detailed`, :func:`_compute_dns_sync`
* :func:`scan_prefix` (existing IPAddress records), :func:`discover_prefix` (address space enumeration)
* :func:`execute_single_ping` (shared single-IP execution used by ``SingleIPPingJob``)
* :func:`validate_discovery_target` (call before enqueueing a discovery from any entry point)
* :func:`ensure_user_may_run` (object-permission check for user-initiated jobs)

Result semantics
----------------
Each probe is classified as a :class:`PingOutcome`. Only ``UP`` and ``DOWN`` (a confirmed "no reply") change
stored state. Operational failures (``ERROR``, ``TRANSPORT_ERROR``, ``TIMEOUT_ERROR``) are counted as ``errors``
and never touch ``PingResult``/``PingHistory``/``ScanEvent``/DNS, never increment ``consecutive_down_count``
and never contribute to stale tagging or removal.
"""

import ipaddress
import itertools
import logging
import math
import os
import re
import socket
import subprocess
import time
import uuid
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum

import dns.exception
import dns.resolver
import dns.reversename
from django.core.exceptions import PermissionDenied
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _

from .ssh import (
    SSHConfigurationError,
    SSHError,
    SSHSession,
    SSHTransportError,
    build_remote_ping_argv,
    ssh_session,
    start_master,
    stop_master,
    validate_jumphost,
)

logger = logging.getLogger('netbox.netbox_ping')

__all__ = (
    'ACTION_PERMISSIONS',
    'DB_INT_MAX',
    'DEFAULT_MAX_DISCOVERY_TARGETS',
    'HARD_MAX_DISCOVERY_TARGETS',
    'DiscoveryTargetLimitError',
    'DnsResult',
    'DnsStatus',
    'auto_schedule_filter',
    'has_unconstrained_perm',
    'PersistencePlan',
    'PingObservation',
    'PingOutcome',
    'SSHConfigurationError',
    'SSHError',
    'SSHSession',
    'SSHTransportError',
    'TransportInfo',
    'clamp_workers',
    'discover_prefix',
    'ensure_user_may_run',
    'execute_single_ping',
    'find_parent_prefix',
    'get_max_discovery_targets',
    'iter_discovery_hosts',
    'ping_host',
    'ping_transport',
    'resolve_dns',
    'resolve_dns_detailed',
    'resolve_jumphost',
    'run_bounded',
    'saturate_int',
    'scan_prefix',
    'ssh_session',
    'usable_host_count',
    'validate_discovery_target',
)

# ── Limits ────────────────────────────────────────────────────────────────

#: Default discovery limit in addresses (IPv4 /20, IPv6 /116). Override with
#: PLUGINS_CONFIG['netbox_ping']['max_discovery_targets'].
DEFAULT_MAX_DISCOVERY_TARGETS = 4096
#: Absolute ceiling, applied even if a larger value is configured.
HARD_MAX_DISCOVERY_TARGETS = 65536
MIN_WORKERS = 1
MAX_WORKERS = 256
DEFAULT_WORKERS = 100
#: Max value of a PostgreSQL ``integer`` column (SubnetScanResult.total_hosts etc.).
DB_INT_MAX = 2147483647
PING_COUNT_BOUNDS = (1, 20)
PING_TIMEOUT_BOUNDS = (1, 30)  # seconds, passed to ``ping -W``
DNS_TIMEOUT = 2.0
DNS_LIFETIME = 4.0
BATCH = 1000
ID_BATCH = 5000
PROGRESS_INTERVAL = 60  # seconds between progress log lines

#: Tags whose slug protects an IP address from stale auto-removal.
PROTECTED_TAG_SLUGS = ('protected', 'netbox-ping-protect')

#: Model permissions required (in addition to object-level view on the target) per action.
ACTION_PERMISSIONS = {
    'scan': ('netbox_ping.add_pinghistory',),
    'ping': ('netbox_ping.add_pinghistory',),
    'discover': ('netbox_ping.add_pingresult', 'ipam.add_ipaddress'),
}


class DiscoveryTargetLimitError(ValueError):
    """The prefix is too large (or invalid) to enumerate for discovery. ``str(exc)`` is user-readable."""


def saturate_int(value, maximum=DB_INT_MAX):
    """Clamp a (possibly huge) non-negative integer to ``[0, maximum]`` for DB integer columns."""
    return max(0, min(int(value), maximum))


def clamp_workers(value, default=DEFAULT_WORKERS):
    """Return a worker count in [MIN_WORKERS, MAX_WORKERS]; invalid input falls back to ``default``."""
    if isinstance(value, bool):
        value = default
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        value = default
    return max(MIN_WORKERS, min(value, MAX_WORKERS))


def _coerce_bounded_int(value, bounds, default):
    """Coerce ``value`` to an int (ceil for floats) clamped to ``bounds``; invalid input yields ``default``."""
    lo, hi = bounds
    if isinstance(value, bool) or value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return max(lo, min(math.ceil(number), hi))


def coerce_ping_count(value):
    return _coerce_bounded_int(value, PING_COUNT_BOUNDS, 2)


def coerce_ping_timeout(value):
    return _coerce_bounded_int(value, PING_TIMEOUT_BOUNDS, 1)


def get_max_discovery_targets():
    """Configured discovery limit (addresses), defaulting to 4096 and never above 65536."""
    configured = DEFAULT_MAX_DISCOVERY_TARGETS
    try:
        from django.conf import settings as django_settings
        plugin_cfg = (getattr(django_settings, 'PLUGINS_CONFIG', None) or {}).get('netbox_ping') or {}
        raw = plugin_cfg.get('max_discovery_targets', DEFAULT_MAX_DISCOVERY_TARGETS)
        if not isinstance(raw, bool):
            configured = int(raw)
    except (TypeError, ValueError, AttributeError):
        configured = DEFAULT_MAX_DISCOVERY_TARGETS
    if configured < 1:
        configured = DEFAULT_MAX_DISCOVERY_TARGETS
    return min(configured, HARD_MAX_DISCOVERY_TARGETS)


def _to_network(prefix):
    """Return an ``ipaddress`` network for a Prefix instance, netaddr network or string."""
    value = getattr(prefix, 'prefix', prefix)
    return ipaddress.ip_network(str(value), strict=False)


def usable_host_count(network):
    """
    Number of addresses discovery would probe (and the utilization denominator).

    IPv4: excludes network/broadcast below /31. IPv6: excludes the Subnet-Router anycast address below /127.
    May be astronomically large for IPv6; use :func:`saturate_int` before storing it.
    """
    total = network.num_addresses
    if network.version == 4:
        return total - 2 if network.prefixlen < 31 else total
    return total - 1 if network.prefixlen < 127 else total


def iter_discovery_hosts(network):
    """Lazily yield the addresses counted by :func:`usable_host_count` (never materializes the range)."""
    first = int(network.network_address)
    last = int(network.broadcast_address)
    if network.version == 4:
        if network.prefixlen < 31:
            first, last = first + 1, last - 1
        factory = ipaddress.IPv4Address
    else:
        if network.prefixlen < 127:
            first += 1
        factory = ipaddress.IPv6Address
    for value in range(first, last + 1):
        yield factory(value)


def validate_discovery_target(prefix_obj, max_targets=None):
    """
    Validate that ``prefix_obj`` may be enumerated by discovery. Call this before enqueueing a discovery job
    (manual, bulk, scheduled or API) and it is called again by :func:`discover_prefix` itself.

    Returns ``(network, target_count)``. Raises :class:`DiscoveryTargetLimitError` with a readable message.
    Nothing proportional to the prefix size is allocated.
    """
    try:
        network = _to_network(prefix_obj)
    except (TypeError, ValueError) as e:
        raise DiscoveryTargetLimitError(_('Invalid prefix for discovery: %(error)s') % {'error': e}) from None
    limit = get_max_discovery_targets() if max_targets is None else max(1, min(int(max_targets),
                                                                               HARD_MAX_DISCOVERY_TARGETS))
    if network.num_addresses > limit:
        family = f'IPv{network.version}'
        raise DiscoveryTargetLimitError(
            _('Refusing to discover %(network)s: it contains %(addresses)s addresses, more than the '
              'configured limit of %(limit)s (%(family)s). Discover smaller child prefixes or raise '
              "PLUGINS_CONFIG['netbox_ping']['max_discovery_targets'] (hard maximum %(maximum)s).") % {
                'network': network, 'addresses': f'{network.num_addresses:,}', 'limit': f'{limit:,}',
                'family': family, 'maximum': f'{HARD_MAX_DISCOVERY_TARGETS:,}',
            }
        )
    return network, usable_host_count(network)


def auto_schedule_filter(settings):
    """
    Prefix filter for automatic scheduling, by address family.

    ``max_prefix_size`` is an IPv4 mask length, so it limits IPv4 prefixes only. IPv6 prefixes of any size are
    included: scans only probe registered addresses, and discovery is separately bounded by
    :func:`validate_discovery_target`.
    """
    return Q(prefix__family=4, prefix__net_mask_length__gte=settings.max_prefix_size) | Q(prefix__family=6)


# ── Ping ──────────────────────────────────────────────────────────────────

class PingOutcome(str, Enum):
    """In-memory classification of a single probe (not stored in the DB)."""

    UP = 'up'
    DOWN = 'down'                        # confirmed: ping ran and received no reply
    ERROR = 'error'                      # execution error: missing binary, permission, OSError, rc >= 2 ...
    TRANSPORT_ERROR = 'transport_error'  # SSH transport failure (ssh rc 255)
    TIMEOUT_ERROR = 'timeout_error'      # the ping process itself exceeded its timeout (NOT a confirmed down)
    SKIPPED = 'skipped'

    @property
    def is_failure(self):
        return self in OPERATIONAL_FAILURES

    def __str__(self):
        return self.value


OPERATIONAL_FAILURES = frozenset({PingOutcome.ERROR, PingOutcome.TRANSPORT_ERROR, PingOutcome.TIMEOUT_ERROR})

_SEND_FAILURE_RE = re.compile(r'\bping6?: (?:sendmsg|sendto|connect)\b')
_RTT_RE = re.compile(r'(?:rtt|round-trip) min/avg/max(?:/[a-z]+)? = [\d.]+/([\d.]+)/')


def _ping_result(outcome, rtt=None, error=''):
    return {
        'is_reachable': outcome is PingOutcome.UP,
        'response_time_ms': rtt,
        'outcome': outcome,
        'error': error,
    }


def _last_line(text, limit=200):
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    if not isinstance(text, str):
        return ''
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    return lines[-1][:limit] if lines else ''


def ping_host(ip, count=2, timeout=1, ssh_socket=None, ssh_target=None, *, session=None):
    """
    Ping a single IP address, locally or through an SSH ControlMaster.

    ``session`` (an :class:`SSHSession` from :func:`ssh_session`) is preferred; the legacy
    ``ssh_socket``/``ssh_target`` pair is still accepted. Returns a dict with ``is_reachable`` (bool),
    ``response_time_ms`` (float or None), ``outcome`` (:class:`PingOutcome`) and ``error`` (str, no secrets).

    Exit codes: 0 = reply (UP), 1 = no reply (DOWN), anything else = ERROR; for SSH additionally
    255 = TRANSPORT_ERROR and 126/127 = ping not executable/missing on the jumphost.
    """
    try:
        target = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return _ping_result(PingOutcome.ERROR, error='invalid IP address')
    if getattr(target, 'scope_id', None):
        return _ping_result(PingOutcome.ERROR, error='scoped IPv6 addresses are not supported')
    count = coerce_ping_count(count)
    timeout = coerce_ping_timeout(timeout)
    remote = session is not None or bool(ssh_socket and ssh_target)

    try:
        if remote:
            argv = build_remote_ping_argv(target, count, timeout, session=session,
                                          ssh_socket=ssh_socket, ssh_target=ssh_target)
        else:
            argv = ['ping', '-c', str(count), '-W', str(timeout), '--', str(target)]
    except (SSHConfigurationError, ValueError) as e:
        return _ping_result(PingOutcome.ERROR, error=str(e))

    proc_timeout = count * (timeout + 1) + (10 if remote else 2)
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=proc_timeout, check=False)
    except subprocess.TimeoutExpired:
        logger.debug(f'Ping process timed out for {target}')
        return _ping_result(PingOutcome.TIMEOUT_ERROR, error=f'ping process exceeded {proc_timeout}s')
    except FileNotFoundError:
        binary = 'ssh' if remote else 'ping'
        return _ping_result(PingOutcome.ERROR, error=f'{binary} executable not found')
    except PermissionError:
        return _ping_result(PingOutcome.ERROR, error='permission denied running ping')
    except OSError as e:
        logger.warning(f'Ping subprocess failed for {target}: {type(e).__name__}')
        return _ping_result(PingOutcome.ERROR, error=f'could not run ping: {e.strerror or type(e).__name__}')

    rc = result.returncode
    if rc == 0:
        rtt = None
        stdout = result.stdout if isinstance(result.stdout, str) else ''
        match = _RTT_RE.search(stdout)
        if match:
            rtt = float(match.group(1))
        return _ping_result(PingOutcome.UP, rtt)
    if rc == 1:
        # iputils also exits 1 when the probe never left the host (e.g. "ping: sendmsg: Network is
        # unreachable"). That says nothing about the target, so it must not count as DOWN.
        stderr = result.stderr if isinstance(result.stderr, str) else ''
        if _SEND_FAILURE_RE.search(stderr):
            return _ping_result(PingOutcome.ERROR, error=f'probe not sent: {_last_line(stderr)}')
        return _ping_result(PingOutcome.DOWN)
    detail = _last_line(getattr(result, 'stderr', ''))
    if session is not None and detail:
        for path in (session.config.key_file, session.config.known_hosts_file):
            if path:
                detail = detail.replace(path, '<file>')
    suffix = f': {detail}' if detail else ''
    if remote and rc == 255:
        return _ping_result(PingOutcome.TRANSPORT_ERROR, error=f'SSH transport failed (exit 255){suffix}')
    if remote and rc == 127:
        return _ping_result(PingOutcome.ERROR, error='ping not found on jumphost (exit 127)')
    if remote and rc == 126:
        return _ping_result(PingOutcome.ERROR, error='ping not executable on jumphost (exit 126)')
    return _ping_result(PingOutcome.ERROR, error=f'ping exited with status {rc}{suffix}')


# ── DNS ───────────────────────────────────────────────────────────────────

class DnsStatus(str, Enum):
    FOUND = 'found'
    NXDOMAIN = 'nxdomain'          # authoritative: name does not exist
    NO_ANSWER = 'no_answer'        # authoritative: no PTR record
    TIMEOUT = 'timeout'
    SERVFAIL = 'servfail'          # all nameservers failed (SERVFAIL/REFUSED/...)
    UNAVAILABLE = 'unavailable'    # resolver/system error, no usable nameservers
    INVALID = 'invalid'            # invalid input IP or invalid PTR target
    NOT_ATTEMPTED = 'not_attempted'

    def __str__(self):
        return self.value


AUTHORITATIVE_MISSING = frozenset({DnsStatus.NXDOMAIN, DnsStatus.NO_ANSWER})
_DNS_NAME_RE = re.compile(r'^[0-9a-z_-]+(\.[0-9a-z_-]+)*$')


@dataclass(frozen=True)
class DnsResult:
    status: DnsStatus
    hostname: str = ''
    error: str = ''

    @property
    def found(self):
        return self.status is DnsStatus.FOUND

    @property
    def attempted(self):
        return self.status is not DnsStatus.NOT_ATTEMPTED

    @property
    def authoritative_missing(self):
        return self.status in AUTHORITATIVE_MISSING


DNS_NOT_ATTEMPTED = DnsResult(DnsStatus.NOT_ATTEMPTED)


def _pick_hostname(candidates):
    """Deterministically choose the first valid name (sorted); returns DnsResult."""
    names = sorted({c.rstrip('.').lower() for c in candidates if c and c.rstrip('.')})
    valid = [n for n in names if len(n) <= 255 and _DNS_NAME_RE.match(n)]
    if valid:
        return DnsResult(DnsStatus.FOUND, valid[0])
    if names:
        return DnsResult(DnsStatus.INVALID, error='PTR target is not a valid DNS name')
    return DnsResult(DnsStatus.NO_ANSWER)


def _resolve_with_socket(addr):
    """System resolver fallback, used ONLY when no DNS servers are configured and dnspython has no config."""
    try:
        hostname = socket.gethostbyaddr(str(addr))[0]
    except socket.herror as e:
        code = e.args[0] if e.args else None
        if code == 1:   # HOST_NOT_FOUND
            return DnsResult(DnsStatus.NXDOMAIN)
        if code == 4:   # NO_DATA
            return DnsResult(DnsStatus.NO_ANSWER)
        if code == 2:   # TRY_AGAIN
            return DnsResult(DnsStatus.SERVFAIL, error='temporary resolver failure')
        return DnsResult(DnsStatus.UNAVAILABLE, error='resolver error')
    except TimeoutError:
        return DnsResult(DnsStatus.TIMEOUT)
    except (OSError, UnicodeError) as e:
        return DnsResult(DnsStatus.UNAVAILABLE, error=type(e).__name__)
    return _pick_hostname([hostname])


def resolve_dns_detailed(ip, servers=None, *, timeout=DNS_TIMEOUT, lifetime=DNS_LIFETIME):
    """
    Reverse (PTR) lookup returning a :class:`DnsResult`.

    Uses dnspython with the configured ``servers`` (IP addresses). Without servers the system configuration
    (/etc/resolv.conf) is used via dnspython; only if that is unavailable does it fall back to
    :func:`socket.gethostbyaddr`.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return DnsResult(DnsStatus.INVALID, error='invalid IP address')

    configured = [str(s).strip() for s in (servers or []) if s and str(s).strip()]
    nameservers = []
    for server in configured:
        try:
            nameservers.append(str(ipaddress.ip_address(server)))
        except ValueError:
            logger.debug('Ignoring invalid DNS server address in settings')
    if configured and not nameservers:
        return DnsResult(DnsStatus.UNAVAILABLE, error='no valid DNS server addresses configured')

    if nameservers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers
    else:
        try:
            resolver = dns.resolver.Resolver()
        except (dns.resolver.NoResolverConfiguration, OSError):
            return _resolve_with_socket(addr)
    resolver.timeout = timeout
    resolver.lifetime = lifetime

    try:
        qname = dns.reversename.from_address(str(addr))
        resolve = getattr(resolver, 'resolve', None) or resolver.query
        answer = resolve(qname, 'PTR')
    except dns.resolver.NXDOMAIN:
        return DnsResult(DnsStatus.NXDOMAIN)
    except dns.resolver.NoAnswer:
        return DnsResult(DnsStatus.NO_ANSWER)
    except dns.exception.Timeout:
        return DnsResult(DnsStatus.TIMEOUT)
    except dns.resolver.NoNameservers:
        return DnsResult(DnsStatus.SERVFAIL, error='all nameservers failed')
    except dns.exception.DNSException as e:
        return DnsResult(DnsStatus.UNAVAILABLE, error=type(e).__name__)
    except (OSError, ValueError) as e:
        return DnsResult(DnsStatus.UNAVAILABLE, error=type(e).__name__)
    return _pick_hostname([rdata.target.to_text() for rdata in answer])


def resolve_dns(ip, servers=None):
    """Backward-compatible reverse lookup: the hostname (lowercase) when found, otherwise ''."""
    result = resolve_dns_detailed(ip, servers)
    if not result.found:
        logger.debug(f'DNS lookup for {ip}: {result.status}')
    return result.hostname if result.found else ''


def _compute_dns_sync(dns_name, is_reachable, dns_attempted, current_netbox_dns, settings, *, dns_status=None):
    """
    Decide whether to update IPAddress.dns_name and what the new value should be.

    ``dns_status`` (a :class:`DnsStatus`) is optional for backward compatibility. When given, an empty result
    clears the NetBox value ONLY for an authoritative miss (NXDOMAIN / NO_ANSWER), never for timeouts,
    SERVFAIL, unavailable resolvers or lookups that were not attempted.

    Returns (should_update, new_value).
    """
    if not settings or not settings.dns_sync_to_netbox:
        return False, ''

    if not dns_attempted:
        # DNS not attempted (e.g. host down and lookup skipped) → don't touch
        return False, ''

    if dns_name:
        # DNS found → write it
        if dns_name != current_netbox_dns:
            return True, dns_name
        return False, ''

    # DNS empty
    if dns_status is not None and DnsStatus(dns_status) not in AUTHORITATIVE_MISSING:
        # Lookup failed (timeout/SERVFAIL/unavailable/invalid) → never clear on uncertain data
        return False, ''

    if is_reachable and settings.dns_preserve_if_alive:
        # Host alive + preserve enabled → don't touch
        return False, ''

    if settings.dns_clear_on_missing and current_netbox_dns:
        # Clear enabled and there's something to clear
        return True, ''

    return False, ''


# ── Bounded concurrency ───────────────────────────────────────────────────

def run_bounded(func, items, max_workers, on_done):
    """
    Run ``func(item)`` for every item of the (lazy) iterable in a thread pool with at most
    ``2 * workers`` futures in flight. ``on_done(item, result, exc)`` is called on the calling thread
    for each completed item (``exc`` is the exception raised by ``func`` or None).

    Returns the number of submitted items. On an exception in the caller (e.g. job timeout) pending work
    is cancelled before re-raising.
    """
    workers = clamp_workers(max_workers)
    window = 2 * workers
    iterator = iter(items)
    pending = {}
    submitted = 0
    exhausted = False
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='netbox-ping')
    try:
        while True:
            if not exhausted and len(pending) < window:
                batch = list(itertools.islice(iterator, window - len(pending)))
                if len(batch) < window - len(pending):
                    exhausted = True
                for item in batch:
                    pending[executor.submit(func, item)] = item
                submitted += len(batch)
            if not pending:
                break
            done, _pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                item = pending.pop(future)
                try:
                    result = future.result()
                except Exception as exc:  # noqa: BLE001 - worker failures become per-item errors
                    on_done(item, None, exc)
                else:
                    on_done(item, result, None)
    except BaseException:
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    executor.shutdown(wait=True)
    return submitted


class _Progress:
    def __init__(self, log, label, total):
        self.log, self.label, self.total = log, label, total
        self.done = 0
        self.up = 0
        self.errors = 0
        self._last = time.monotonic()

    def tick(self, outcome):
        self.done += 1
        if outcome is PingOutcome.UP:
            self.up += 1
        elif outcome in OPERATIONAL_FAILURES:
            self.errors += 1
        now = time.monotonic()
        if now - self._last >= PROGRESS_INTERVAL or self.done == self.total:
            self.log.info(f'{self.label}: {self.done}/{self.total} ({self.up} up, {self.errors} errors)')
            self._last = now


# ── Transport (local / SSH jumphost) ──────────────────────────────────────

def resolve_jumphost(prefix, settings):
    """
    Decide how to reach the targets in ``prefix``. Returns ``(SSHJumpHost|None, fallback_to_local)``.

    Precedence:

    1. per-prefix *Force Local*: local ping;
    2. per-prefix *Force SSH*: the prefix jumphost, else the default jumphost, even when SSH is disabled
       globally, and never with a local fallback;
    3. *Follow Global*: local ping when SSH is disabled globally, otherwise the default jumphost with the
       ``ssh_fallback_to_local`` policy.

    Raises :class:`SSHConfigurationError` when SSH is required but no jumphost is configured.
    """
    from .models import PrefixSchedule

    schedule = PrefixSchedule.objects.filter(prefix=prefix).first() if prefix is not None else None
    mode = schedule.ping_mode if schedule else 'follow_global'

    if mode == 'force_local':
        return None, True
    if mode == 'force_ssh':
        jumphost = schedule.custom_jumphost or settings.default_jumphost
        if jumphost is None:
            raise SSHConfigurationError(
                'This prefix is set to "Force SSH Jumphost" but neither the prefix nor the global settings '
                'define a jumphost.'
            )
        return jumphost, False
    if not settings.ssh_jumphost_enabled:
        return None, True
    fallback = settings.ssh_fallback_to_local
    if settings.default_jumphost is None and not fallback:
        raise SSHConfigurationError(
            'SSH jumphost routing is enabled without local fallback, but no default jumphost is configured.'
        )
    return settings.default_jumphost, fallback


@dataclass
class TransportInfo:
    session: SSHSession | None = None
    requested: bool = False      # a jumphost was configured for this run
    fallback_used: bool = False  # SSH failed and local ping was used instead
    error: str = ''

    @property
    def mode(self):
        return 'ssh' if self.session is not None else 'local'

    @property
    def degraded(self):
        """True when jumphost routing was requested but is not in use."""
        return self.requested and self.session is None


@contextmanager
def ping_transport(jumphost, fallback_to_local, log=None):
    """
    Yield a :class:`TransportInfo`. With a jumphost an SSH session is established (and always torn down).
    If SSH fails and ``fallback_to_local`` is True a warning is logged and local ping is used; otherwise the
    SSHError propagates and nothing is pinged.
    """
    log = log or logger
    if jumphost is None:
        yield TransportInfo()
        return
    with ExitStack() as stack:
        try:
            session = stack.enter_context(ssh_session(jumphost))
        except SSHError as e:
            if fallback_to_local is not True:
                raise
            log.warning(f'SSH jumphost unavailable, falling back to local ping: {e}')
            info = TransportInfo(requested=True, fallback_used=True, error=str(e))
        else:
            info = TransportInfo(session=session, requested=True)
        yield info


def _start_ssh_master(jumphost, socket_path):
    """Legacy API: establish a ControlMaster at ``socket_path``. Raises SSHConfigurationError/SSHTransportError."""
    start_master(validate_jumphost(jumphost), socket_path)


def _stop_ssh_master(jumphost, socket_path):
    """Legacy API: tear down a ControlMaster and remove its socket. Never raises."""
    try:
        config = validate_jumphost(jumphost)
    except SSHError:
        config = None
    if config is not None:
        stop_master(config, socket_path)
        return
    try:
        os.unlink(socket_path)
    except OSError:
        pass


# ── Permissions ───────────────────────────────────────────────────────────

def ensure_user_may_run(user, obj, action):
    """
    Raise ``django.core.exceptions.PermissionDenied`` unless ``user`` may run ``action`` on ``obj``.

    * ``user is None`` means a scheduled/system job (see ``netbox_ping.jobs`` docstring) and is allowed.
    * Otherwise the user must be active, ``obj`` must be visible via ``Model.objects.restrict(user, 'view')``
      and the user needs the model permissions listed in :data:`ACTION_PERMISSIONS` for the action.
    """
    from django.core.exceptions import PermissionDenied

    if action not in ACTION_PERMISSIONS:
        raise ValueError(f'Unknown action {action!r}')
    if user is None:
        return
    if not getattr(user, 'is_active', False):
        raise PermissionDenied(f'User {user} is inactive and may not {action}.')
    model = type(obj)
    if not model.objects.restrict(user, 'view').filter(pk=obj.pk).exists():
        raise PermissionDenied(f'User {user} may not {action} {model._meta.verbose_name} {obj}.')
    missing = [perm for perm in ACTION_PERMISSIONS[action] if not user.has_perm(perm)]
    if missing:
        raise PermissionDenied(f'User {user} lacks permission(s) {", ".join(missing)} to {action} {obj}.')


def has_unconstrained_perm(user, perm):
    """
    True if ``user`` holds ``perm`` without object constraints. ``has_perm()`` alone is True for any
    constrained grant, which is not enough for actions whose targets are not known in advance.
    """
    if not user.has_perm(perm):
        return False
    if user.is_superuser:
        return True
    return any(not c for c in getattr(user, '_object_perm_cache', {}).get(perm, []))


def _record_change(obj, action, user, request_id):
    """
    Write a NetBox change-log record for a job's write. Jobs run without a request, so NetBox's change-logging
    signals do nothing there. ``user`` is None for scheduled system jobs.
    """
    change = obj.to_objectchange(action)
    if change is None:
        return
    change.user = user
    change.user_name = user.username if user else 'netbox-ping'
    change.request_id = request_id
    change.save()


# ── Persistence (shared by scan, single ping) ─────────────────────────────

@dataclass
class PingObservation:
    ip_obj: object
    outcome: PingOutcome
    response_time_ms: float | None = None
    error: str = ''
    dns: DnsResult = field(default=DNS_NOT_ATTEMPTED)

    @property
    def dns_name(self):
        return self.dns.hostname if self.dns.found else ''


def _session_workers(workers, session):
    """Probes over SSH share one connection; sshd refuses sessions beyond MaxSessions (default 10)."""
    if session is None:
        return workers
    from django.conf import settings as django_settings

    config = getattr(django_settings, 'PLUGINS_CONFIG', {}).get('netbox_ping', {})
    try:
        limit = int(config.get('ssh_max_sessions', 8))
    except (TypeError, ValueError):
        limit = 8
    return max(1, min(workers, limit))


def _confirm_through_route(data, fallback_used):
    """With a local fallback, "no reply" does not prove the host is down on the intended route."""
    if fallback_used and data['outcome'] is PingOutcome.DOWN:
        return _ping_result(
            PingOutcome.TRANSPORT_ERROR,
            error='jumphost unavailable and no reply to the local fallback ping; host state unconfirmed',
        )
    return data


def _observe(ip_str, count, timeout, session, perform_dns, dns_servers, fallback_used=False):
    """Worker-thread probe: ping + optional reverse DNS for reachable hosts. No DB access."""
    data = _confirm_through_route(
        ping_host(ip_str, count=count, timeout=timeout, session=session), fallback_used,
    )
    dns_result = DNS_NOT_ATTEMPTED
    if perform_dns and data['outcome'] is PingOutcome.UP:
        dns_result = resolve_dns_detailed(ip_str, dns_servers)
    return data, dns_result


def _observation_from(ip_obj, data, dns_result):
    return PingObservation(
        ip_obj=ip_obj,
        outcome=PingOutcome(data.get('outcome') or (PingOutcome.UP if data.get('is_reachable') else PingOutcome.DOWN)),
        response_time_ms=data.get('response_time_ms'),
        error=data.get('error', '') or '',
        dns=dns_result or DNS_NOT_ATTEMPTED,
    )


class PersistencePlan:
    """
    Accumulates the state transition of many IPs and writes them in one transaction.

    The same :meth:`apply` logic is used by :func:`scan_prefix` and :func:`execute_single_ping`.
    """

    UPDATE_FIELDS = (
        'is_reachable', 'is_skipped', 'response_time_ms', 'dns_name',
        'last_checked', 'last_seen', 'consecutive_down_count', 'is_stale',
    )

    def __init__(self, prefix=None, dns_settings=None, now=None, user=None):
        self.user = user  # None: scheduled system job
        self.prefix = prefix
        self.dns_settings = dns_settings
        self.now = now or timezone.now()
        self.to_update = []
        self.to_create = []
        self.history = []
        self.ip_dns_updates = []
        self.dns_history = []
        self.events = []
        self.counts = Counter()
        self.confirmed_down_ids = set()
        self.error_ids = set()

    def _event(self, event_type, ip_obj, detail):
        from .models import ScanEvent
        self.events.append(ScanEvent(event_type=event_type, prefix=self.prefix, ip_address=ip_obj, detail=detail))

    def apply(self, obs, existing):
        """Record the effect of one observation. ``existing`` is the IP's PingResult or None."""
        from .models import DnsHistory, PingHistory, PingResult

        ip_obj = obs.ip_obj
        if obs.outcome in OPERATIONAL_FAILURES:
            self.counts['errors'] += 1
            self.error_ids.add(ip_obj.pk)
            return
        if obs.outcome is PingOutcome.SKIPPED:
            self.apply_skipped(ip_obj, existing)
            return

        now = self.now
        reachable = obs.outcome is PingOutcome.UP
        rtt = obs.response_time_ms if reachable else None
        dns_name = obs.dns_name
        if reachable:
            self.counts['up'] += 1
        else:
            self.counts['down'] += 1
            self.confirmed_down_ids.add(ip_obj.pk)

        if existing:
            if not existing.is_skipped:
                if existing.is_reachable and not reachable:
                    self._event('ip_went_down', ip_obj, {
                        'dns_name': existing.dns_name or '',
                        'last_response_ms': existing.response_time_ms,
                    })
                elif not existing.is_reachable and reachable:
                    self._event('ip_came_up', ip_obj, {
                        'dns_name': dns_name or existing.dns_name or '',
                        'response_time_ms': rtt,
                    })
            existing.is_reachable = reachable
            existing.is_skipped = False
            existing.response_time_ms = rtt
            existing.dns_name = dns_name if dns_name else (existing.dns_name or '')
            existing.last_checked = now
            if reachable:
                existing.last_seen = now
                existing.consecutive_down_count = 0
                existing.is_stale = False
            else:
                existing.consecutive_down_count = (existing.consecutive_down_count or 0) + 1
            self.to_update.append(existing)
        else:
            self.to_create.append(PingResult(
                ip_address=ip_obj,
                is_reachable=reachable,
                is_skipped=False,
                response_time_ms=rtt,
                dns_name=dns_name,
                last_checked=now,
                last_seen=now if reachable else None,
                consecutive_down_count=0 if reachable else 1,
            ))

        self.history.append(PingHistory(
            ip_address=ip_obj,
            is_reachable=reachable,
            response_time_ms=rtt,
            dns_name=dns_name,
            checked_at=now,
        ))

        settings = self.dns_settings
        if settings and settings.dns_sync_to_netbox:
            current = ip_obj.dns_name or ''
            should_update, new_value = _compute_dns_sync(
                dns_name, reachable, obs.dns.attempted, current, settings, dns_status=obs.dns.status,
            )
            if should_update and new_value != current and self._may_change(ip_obj):
                ip_obj.snapshot()
                ip_obj.dns_name = new_value
                self.ip_dns_updates.append(ip_obj)
                self.dns_history.append(DnsHistory(
                    ip_address=ip_obj, old_dns_name=current, new_dns_name=new_value, changed_at=now,
                ))
                self._event('dns_changed', ip_obj, {'old_dns': current, 'new_dns': new_value})

    def _may_change(self, ip_obj):
        if self.user is None:
            return True
        return type(ip_obj).objects.restrict(self.user, 'change').filter(pk=ip_obj.pk).exists()

    def apply_skipped(self, ip_obj, existing):
        """Reserved IPs excluded from the scan: mark skipped, no history."""
        from .models import PingResult

        self.counts['skipped'] += 1
        if existing:
            existing.is_reachable = False
            existing.is_skipped = True
            existing.response_time_ms = None
            existing.last_checked = self.now
            self.to_update.append(existing)
        else:
            self.to_create.append(PingResult(
                ip_address=ip_obj,
                is_reachable=False,
                is_skipped=True,
                response_time_ms=None,
                dns_name='',
                last_checked=self.now,
                last_seen=None,
            ))

    def _drop_vanished(self):
        """Drop rows for IPs deleted while the scan was running (avoids FK violations)."""
        from ipam.models import IPAddress

        ids = {r.ip_address_id for r in self.to_create + self.history}
        ids |= {r.ip_address_id for r in self.to_update}
        ids |= {ip.pk for ip in self.ip_dns_updates}
        if not ids:
            return
        alive = set()
        id_list = list(ids)
        for i in range(0, len(id_list), ID_BATCH):
            alive.update(IPAddress.objects.filter(pk__in=id_list[i:i + ID_BATCH]).values_list('pk', flat=True))
        if alive == ids:
            return
        self.to_update = [r for r in self.to_update if r.ip_address_id in alive]
        self.to_create = [r for r in self.to_create if r.ip_address_id in alive]
        self.history = [r for r in self.history if r.ip_address_id in alive]
        self.ip_dns_updates = [ip for ip in self.ip_dns_updates if ip.pk in alive]
        self.dns_history = [r for r in self.dns_history if r.ip_address_id in alive]
        self.events = [e for e in self.events if e.ip_address_id is None or e.ip_address_id in alive]

    def flush(self, log=None):
        """Write everything atomically. Returns the {event_type: count} of created events."""
        from .models import DnsHistory, PingHistory, PingResult, ScanEvent

        log = log or logger
        self._drop_vanished()
        with transaction.atomic():
            for i in range(0, len(self.to_update), BATCH):
                PingResult.objects.bulk_update(self.to_update[i:i + BATCH], list(self.UPDATE_FIELDS))
            for i in range(0, len(self.to_create), BATCH):
                # ignore_conflicts: a concurrent job may have created the PingResult meanwhile
                PingResult.objects.bulk_create(self.to_create[i:i + BATCH], ignore_conflicts=True)
            for i in range(0, len(self.history), BATCH):
                PingHistory.objects.bulk_create(self.history[i:i + BATCH])
            request_id = uuid.uuid4()
            for ip_obj in self.ip_dns_updates:
                ip_obj.save(update_fields=['dns_name', 'last_updated'])
                _record_change(ip_obj, 'update', self.user, request_id)
            for i in range(0, len(self.dns_history), BATCH):
                DnsHistory.objects.bulk_create(self.dns_history[i:i + BATCH])
            for i in range(0, len(self.events), BATCH):
                ScanEvent.objects.bulk_create(self.events[i:i + BATCH])
        log.info(
            f'Saved results: {len(self.to_update)} updated, {len(self.to_create)} created, '
            f'{len(self.history)} history, {len(self.ip_dns_updates)} DNS update(s), {len(self.events)} event(s)'
        )
        return dict(Counter(e.event_type for e in self.events))


def _fetch_existing_results(ip_ids):
    from .models import PingResult

    existing = {}
    for i in range(0, len(ip_ids), ID_BATCH):
        for pr in PingResult.objects.filter(ip_address_id__in=ip_ids[i:i + ID_BATCH]):
            existing[pr.ip_address_id] = pr
    return existing


# ── Stale handling (scan only) ────────────────────────────────────────────

def _tag_stale(prefix_obj, candidate_ids, stale_settings, now, log):
    """Tag confirmed-down IPs as stale. Returns the list of ScanEvents (already saved)."""
    from .models import PingResult, ScanEvent

    scans_thresh = stale_settings.stale_scans_threshold
    days_thresh = stale_settings.stale_days_threshold
    if not candidate_ids or (scans_thresh <= 0 and days_thresh <= 0):
        return []
    to_update, events = [], []
    ids = list(candidate_ids)
    for i in range(0, len(ids), ID_BATCH):
        prs = PingResult.objects.filter(
            ip_address_id__in=ids[i:i + ID_BATCH], is_reachable=False, is_skipped=False, is_stale=False,
        ).select_related('ip_address')
        for pr in prs:
            stale_now = scans_thresh > 0 and pr.consecutive_down_count >= scans_thresh
            if days_thresh > 0:
                # Never seen online → use last_checked as reference
                reference = pr.last_seen or pr.created
                if reference is not None and (now - reference) >= timedelta(days=days_thresh):
                    stale_now = True
            if stale_now:
                pr.is_stale = True
                to_update.append(pr)
                events.append(ScanEvent(
                    event_type='ip_went_stale',
                    prefix=prefix_obj,
                    ip_address=pr.ip_address,
                    detail={
                        'dns_name': pr.dns_name or '',
                        'consecutive_down_count': pr.consecutive_down_count,
                        'last_seen': str(pr.last_seen) if pr.last_seen else None,
                    },
                ))
    if to_update:
        with transaction.atomic():
            for i in range(0, len(to_update), BATCH):
                PingResult.objects.bulk_update(to_update[i:i + BATCH], ['is_stale'])
            for i in range(0, len(events), BATCH):
                ScanEvent.objects.bulk_create(events[i:i + BATCH])
        log.info(f'Tagged {len(to_update)} IP(s) as stale')
    return events


def _primary_ip_ids(ip_ids):
    """IDs among ``ip_ids`` that are a primary/OOB IP of a Device, VirtualDeviceContext or VirtualMachine."""
    from django.apps import apps

    found = set()
    for label, field_names in (
        ('dcim.Device', ('primary_ip4', 'primary_ip6', 'oob_ip')),
        ('dcim.VirtualDeviceContext', ('primary_ip4', 'primary_ip6')),
        ('virtualization.VirtualMachine', ('primary_ip4', 'primary_ip6')),
    ):
        try:
            model = apps.get_model(label)
        except LookupError:
            continue
        model_fields = {f.name for f in model._meta.get_fields()}
        for name in field_names:
            if name in model_fields:
                found.update(model.objects.filter(**{f'{name}_id__in': ip_ids}).values_list(f'{name}_id', flat=True))
    return found


def _removable_ip_queryset(ip_ids):
    """IPAddresses in ``ip_ids`` that are not protected (status/assignment/role/NAT/tags)."""
    from django.db.models import Q
    from ipam.models import IPAddress

    return (
        IPAddress.objects.filter(pk__in=ip_ids)
        .exclude(status='reserved')
        .filter(assigned_object_id__isnull=True, nat_inside__isnull=True)
        .exclude(pk__in=IPAddress.objects.filter(nat_inside__isnull=False).values('nat_inside_id'))
        .filter(Q(role__isnull=True) | Q(role=''))
        .exclude(tags__slug__in=PROTECTED_TAG_SLUGS)
    )


def _remove_stale(prefix_obj, candidate_ids, stale_settings, now, log, user=None):
    """
    Delete stale, unprotected IPs that were confirmed DOWN in this scan. Runs in a transaction with row locks;
    every IP gets an explicit change-log record (jobs have no request) and is deleted with ``.delete()``. The removal event is
    stored without the IP FK (it would cascade) but with the address in ``detail``. Returns removed IP ids.
    """
    from django.core.exceptions import ValidationError
    from django.db import DatabaseError
    from django.db.models import Q
    from django.db.models.deletion import ProtectedError, RestrictedError

    from utilities.exceptions import AbortRequest

    from .models import PingResult, ScanEvent

    request_id = uuid.uuid4()
    candidate_ids = _drop_stale_excluded(candidate_ids)
    if not candidate_ids:
        return []
    cutoff = now - timedelta(days=stale_settings.stale_remove_days)
    stale_q = Q(is_reachable=False, is_skipped=False, is_stale=True) & (
        Q(last_seen__lte=cutoff) | Q(last_seen__isnull=True, created__lte=cutoff)
    )
    ids = list(candidate_ids)
    eligible = set()
    for i in range(0, len(ids), ID_BATCH):
        eligible.update(PingResult.objects.filter(stale_q, ip_address_id__in=ids[i:i + ID_BATCH])
                        .values_list('ip_address_id', flat=True))
    if not eligible:
        return []

    removed = []
    eligible_list = sorted(eligible)
    for i in range(0, len(eligible_list), BATCH):
        chunk = eligible_list[i:i + BATCH]
        with transaction.atomic():
            locked = list(_removable_ip_queryset(chunk).select_for_update(of=('self',)).order_by('pk'))
            if not locked:
                continue
            locked_ids = [ip.pk for ip in locked]
            protected = _primary_ip_ids(locked_ids)
            results = {
                pr.ip_address_id: pr
                for pr in PingResult.objects.select_for_update().filter(stale_q, ip_address_id__in=locked_ids)
            }
            for ip_obj in locked:
                pr = results.get(ip_obj.pk)
                if pr is None or ip_obj.pk in protected:
                    continue
                try:
                    with transaction.atomic():
                        ScanEvent.objects.create(
                            event_type='ip_removed_stale',
                            prefix=prefix_obj,
                            ip_address=None,
                            detail={
                                'dns_name': pr.dns_name or '',
                                'ip_address': str(ip_obj.address),
                                'last_seen': str(pr.last_seen) if pr.last_seen else None,
                            },
                        )
                        ip_obj.snapshot()
                        _record_change(ip_obj, 'delete', user, request_id)
                        ip_obj.delete()
                except (DatabaseError, ProtectedError, RestrictedError, AbortRequest, ValidationError) as e:
                    log.error(f'Could not remove stale IP {ip_obj.address}: {type(e).__name__}')
                    continue
                removed.append(ip_obj.pk)
    if removed:
        log.info(f'Auto-removed {len(removed)} stale IP(s) from NetBox')
    return removed


def _stale_excluded_for_prefix(prefix_obj):
    from .models import PrefixSchedule

    schedule = PrefixSchedule.objects.filter(prefix=prefix_obj).only('stale_mode').first()
    return bool(schedule and schedule.stale_mode == 'exclude')


def _drop_stale_excluded(ip_ids):
    """Drop IPs inside any prefix (same VRF) whose schedule excludes it from stale handling."""
    from ipam.models import IPAddress

    from .models import PrefixSchedule

    excluded = [s.prefix for s in PrefixSchedule.objects.filter(stale_mode='exclude').select_related('prefix')]
    ids = set(ip_ids)
    for prefix in excluded:
        ids -= set(IPAddress.objects.filter(
            pk__in=ids, vrf_id=prefix.vrf_id, address__net_host_contained=str(prefix.prefix),
        ).values_list('pk', flat=True))
    return sorted(ids)


# ── Scan ──────────────────────────────────────────────────────────────────

def scan_prefix(prefix_obj, dns_servers=None, perform_dns=True, max_workers=100, ping_timeout=1, ping_count=2,
                dns_settings=None, job_logger=None, skip_reserved=False, stale_check=True, jumphost=None,
                fallback_to_local=True, user=None):
    """
    Ping all existing IPs in a prefix. Creates/updates PingResult and SubnetScanResult.

    Never enumerates the address space, so it works for any prefix size (including IPv6 /64). Pings run in a
    bounded thread pool; DB writes happen on the calling thread in transactions.

    Stale auto-removal only runs when ``dns_settings.stale_remove_enabled is True``, the scan completed fully,
    there were zero execution errors and jumphost routing (if requested) was actually used.

    ``total_hosts`` stored in SubnetScanResult is saturated at 2147483647 (PostgreSQL integer max).

    Returns dict: {'total', 'up', 'down', 'skipped', 'stale', 'removed', 'state_changes', 'errors',
    'complete', 'fallback_used', 'removal_skipped_reason'}
    """
    from .models import PingResult, SubnetScanResult

    log = job_logger or logger
    network = _to_network(prefix_obj)
    workers = clamp_workers(max_workers)
    count = coerce_ping_count(ping_count)
    timeout = coerce_ping_timeout(ping_timeout)

    ip_addresses = list(prefix_obj.get_child_ips())
    if skip_reserved:
        pingable_ips = [ip for ip in ip_addresses if ip.status != 'reserved']
        skipped_ips = [ip for ip in ip_addresses if ip.status == 'reserved']
    else:
        pingable_ips, skipped_ips = ip_addresses, []
    if skipped_ips:
        log.info(f'Skipping {len(skipped_ips)} reserved IPs')

    observations = []
    progress = _Progress(log, 'Ping progress', len(pingable_ips))

    with ping_transport(jumphost, fallback_to_local, log) as transport:
        session = transport.session
        workers = _session_workers(workers, session)

        def _task(ip_obj):
            return _observe(str(ip_obj.address.ip), count, timeout, session, perform_dns, dns_servers,
                            fallback_used=transport.fallback_used)

        def _done(ip_obj, result, exc):
            if exc is not None:
                log.error(f'Error pinging {ip_obj.address.ip}: {type(exc).__name__}')
                obs = PingObservation(ip_obj, PingOutcome.ERROR, error=type(exc).__name__)
            else:
                obs = _observation_from(ip_obj, *result)
            observations.append(obs)
            progress.tick(obs.outcome)

        submitted = run_bounded(_task, pingable_ips, workers, _done)
    complete = submitted == len(pingable_ips) == len(observations)

    # Phase 2: persist
    plan = PersistencePlan(prefix=prefix_obj, dns_settings=dns_settings, user=user)
    now = plan.now
    existing_results = _fetch_existing_results([ip.pk for ip in ip_addresses])
    for obs in observations:
        plan.apply(obs, existing_results.get(obs.ip_obj.pk))
    for ip_obj in skipped_ips:
        plan.apply_skipped(ip_obj, existing_results.get(ip_obj.pk))
    state_changes = plan.flush(log)
    errors = plan.counts['errors']
    if errors:
        log.warning(f'{errors} IP(s) could not be checked (execution errors); their state was left unchanged')

    # Phase 3: stale handling — skipped for manual scans and excluded prefixes
    stale_settings = dns_settings
    stale_events = []
    removed_ids = []
    removal_skipped_reason = ''
    if stale_settings and stale_check and not _stale_excluded_for_prefix(prefix_obj):
        if stale_settings.stale_enabled:
            stale_events = _tag_stale(prefix_obj, plan.confirmed_down_ids, stale_settings, now, log)
        if stale_settings.stale_remove_enabled is True and stale_settings.stale_remove_days > 0:
            if transport.degraded:
                removal_skipped_reason = 'jumphost routing was requested but not used'
            elif not complete:
                removal_skipped_reason = 'scan did not complete'
            elif errors:
                removal_skipped_reason = f'{errors} execution error(s) during scan'
            else:
                newly_stale = {e.ip_address.pk for e in stale_events}
                candidates = [pk for pk in plan.confirmed_down_ids if pk not in newly_stale]
                removed_ids = _remove_stale(prefix_obj, candidates, stale_settings, now, log, user=user)
            if removal_skipped_reason:
                log.warning(f'Stale auto-removal skipped: {removal_skipped_reason}')

    # Phase 4: summary
    child_pks = prefix_obj.get_child_ips().values('pk')
    stale_count = PingResult.objects.filter(ip_address__in=child_pks, is_stale=True).count()
    new_count = PingResult.objects.filter(ip_address__in=child_pks, is_new=True).count()
    up = plan.counts['up']
    skipped = plan.counts['skipped']
    removed = len(removed_ids)
    down = max(plan.counts['down'] - removed, 0)

    SubnetScanResult.objects.update_or_create(
        prefix=prefix_obj,
        defaults={
            'total_hosts': saturate_int(usable_host_count(network)),
            'hosts_up': saturate_int(up),
            'hosts_down': saturate_int(down),
            'hosts_skipped': saturate_int(skipped),
            'hosts_stale': saturate_int(stale_count),
            'hosts_new': saturate_int(new_count),
            'last_scanned': timezone.now(),
        },
    )

    if stale_events:
        state_changes['ip_went_stale'] = len(stale_events)
    if removed:
        state_changes['ip_removed_stale'] = removed

    return {
        'total': len(ip_addresses),
        'up': up,
        'down': down,
        'skipped': skipped,
        'stale': stale_count,
        'removed': removed,
        'state_changes': state_changes,
        'errors': errors,
        'complete': complete,
        'fallback_used': transport.fallback_used,
        'removal_skipped_reason': removal_skipped_reason,
    }


# ── Discover ──────────────────────────────────────────────────────────────

def _discovery_vrf(prefix_obj, settings):
    """VRF in which discovered IPs are created (and in which existing IPs are looked up)."""
    inherit = getattr(settings, 'discover_inherit_vrf_from_prefix', None) if settings is not None else None
    if inherit is None:
        try:
            from .models import PluginSettings
            inherit = PluginSettings.load().discover_inherit_vrf_from_prefix
        except Exception:  # noqa: BLE001 - settings table unavailable: keep historic default
            inherit = True
    return prefix_obj.vrf if inherit and prefix_obj.vrf_id else None


def discover_prefix(prefix_obj, dns_servers=None, perform_dns=True, max_workers=100, ping_timeout=1, ping_count=2,
                    dns_settings=None, job_logger=None, jumphost=None, fallback_to_local=True, *, max_targets=None, user=None):
    """
    Ping the whole address range of a prefix to discover hosts not yet in NetBox and create IPAddress +
    PingResult records for them.

    The prefix is validated first (:func:`validate_discovery_target`, default limit 4096 addresses, hard limit
    65536); a too-large prefix raises :class:`DiscoveryTargetLimitError` before anything is allocated. Hosts
    are iterated lazily with bounded in-flight work. Existing IPs are matched in the VRF the new IPs would be
    created in. New IPs use the parent prefix length as mask.

    Returns dict: {'discovered': list[str], 'total_scanned', 'total_up', 'down', 'errors', 'fallback_used'}
    """
    from ipam.models import IPAddress

    from .models import DnsHistory, PingHistory, PingResult, ScanEvent, SubnetScanResult

    network, target_count = validate_discovery_target(prefix_obj, max_targets=max_targets)
    log = job_logger or logger
    workers = clamp_workers(max_workers)
    count = coerce_ping_count(ping_count)
    timeout = coerce_ping_timeout(ping_timeout)
    prefix_length = network.prefixlen
    target_vrf = _discovery_vrf(prefix_obj, dns_settings)
    target_vrf_id = target_vrf.pk if target_vrf is not None else None

    existing = {
        int(addr.ip)
        for addr in IPAddress.objects.filter(
            address__net_host_contained=str(network), vrf_id=target_vrf_id,
        ).values_list('address', flat=True)
    }

    tally = Counter()
    found = []  # (ip_str, ping_data, dns_result) for reachable hosts not in NetBox
    progress = _Progress(log, 'Discovery ping progress', target_count)

    with ping_transport(jumphost, fallback_to_local, log) as transport:
        session = transport.session
        workers = _session_workers(workers, session)

        def _task(host):
            data = _confirm_through_route(
                ping_host(str(host), count=count, timeout=timeout, session=session), transport.fallback_used,
            )
            dns_result = DNS_NOT_ATTEMPTED
            if perform_dns and data['outcome'] is PingOutcome.UP and int(host) not in existing:
                dns_result = resolve_dns_detailed(str(host), dns_servers)
            return data, dns_result

        def _done(host, result, exc):
            if exc is not None:
                log.error(f'Error during discovery of {host}: {type(exc).__name__}')
                outcome = PingOutcome.ERROR
            else:
                data, dns_result = result
                outcome = PingOutcome(data['outcome'])
                if outcome is PingOutcome.UP and int(host) not in existing:
                    found.append((str(host), data, dns_result))
            if outcome is PingOutcome.UP:
                tally['up'] += 1
            elif outcome is PingOutcome.DOWN:
                tally['down'] += 1
            else:
                tally['errors'] += 1
            progress.tick(outcome)

        scanned = run_bounded(_task, iter_discovery_hosts(network), workers, _done)

    if tally['errors']:
        log.warning(f'{tally["errors"]} address(es) could not be checked (execution errors)')

    discovered = []
    now = timezone.now()
    sync_dns = bool(dns_settings and dns_settings.dns_sync_to_netbox)
    request_id = uuid.uuid4()
    for ip_str, data, dns_result in sorted(found, key=lambda f: ipaddress.ip_address(f[0])):
        dns_name = dns_result.hostname if dns_result.found else ''
        try:
            with transaction.atomic():
                # Serialise concurrent discoveries of the same address until this transaction ends
                with connection.cursor() as cursor:
                    cursor.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',
                                   [f'netbox_ping:{target_vrf_id}:{ip_str}'])
                if IPAddress.objects.filter(address__net_host=ip_str, vrf_id=target_vrf_id).exists():
                    continue  # created concurrently
                ip_obj = IPAddress.objects.create(
                    address=f'{ip_str}/{prefix_length}', status='active', dns_name=dns_name, vrf=target_vrf,
                )
                # NetBox's object-permission pattern: create, then check the object against the constraints
                if user is not None and not IPAddress.objects.restrict(user, 'add').filter(pk=ip_obj.pk).exists():
                    raise PermissionDenied(f'{ip_str} is outside the IP addresses you may add')
                _record_change(ip_obj, 'create', user, request_id)
                PingResult.objects.create(
                    ip_address=ip_obj,
                    is_reachable=True,
                    response_time_ms=data['response_time_ms'],
                    dns_name=dns_name,
                    last_checked=now,
                    last_seen=now,
                    is_new=True,
                    discovered_at=now,
                )
                PingHistory.objects.create(
                    ip_address=ip_obj,
                    is_reachable=True,
                    response_time_ms=data['response_time_ms'],
                    dns_name=dns_name,
                    checked_at=now,
                )
                if dns_name and sync_dns:
                    DnsHistory.objects.create(ip_address=ip_obj, old_dns_name='', new_dns_name=dns_name,
                                              changed_at=now)
                ScanEvent.objects.create(
                    event_type='ip_discovered',
                    prefix=prefix_obj,
                    ip_address=ip_obj,
                    detail={'dns_name': dns_name, 'response_time_ms': data['response_time_ms']},
                )
        except Exception as e:  # noqa: BLE001 - one failing IP (validation, signal, DB) must not stop discovery
            log.error(f'Failed to create IP {ip_str}: {type(e).__name__}: {e}')
            continue
        discovered.append(ip_str)

    new_count = PingResult.objects.filter(
        ip_address__in=prefix_obj.get_child_ips().values('pk'), is_new=True,
    ).count()
    SubnetScanResult.objects.update_or_create(
        prefix=prefix_obj,
        defaults={
            'total_hosts': saturate_int(target_count),
            'hosts_up': saturate_int(tally['up']),
            'hosts_down': saturate_int(tally['down']),
            'hosts_new': saturate_int(new_count),
            'last_discovered': timezone.now(),
        },
    )

    return {
        'discovered': discovered,
        'total_scanned': scanned,
        'total_up': tally['up'],
        'down': tally['down'],
        'errors': tally['errors'],
        'fallback_used': transport.fallback_used,
    }


# ── Single IP ─────────────────────────────────────────────────────────────

def find_parent_prefix(ip_obj):
    """Most specific Prefix containing the IP within the IP's own VRF (None if there is none)."""
    from ipam.models import Prefix

    candidates = Prefix.objects.filter(
        prefix__net_contains_or_equals=str(ip_obj.address.ip), vrf_id=ip_obj.vrf_id,
    )
    best = None
    for prefix in candidates:
        key = (prefix.prefix.prefixlen, -prefix.pk)
        if best is None or key > best[0]:
            best = (key, prefix)
    return best[1] if best else None


def execute_single_ping(ip_obj, settings, *, job_logger=None, user=None):
    """
    Ping one IPAddress with the plugin settings (count, timeout, DNS, jumphost of the most specific containing
    prefix in the IP's VRF, fallback policy) and persist the result with the same state-transition logic as
    :func:`scan_prefix`.

    Raises PermissionDenied (``user`` may not act on the IP) or SSHError (SSH failed without fallback).
    Returns dict: {'ip', 'outcome', 'is_reachable', 'response_time_ms', 'error', 'dns_name', 'dns_status',
    'fallback_used', 'state_changes', 'prefix_id'}
    """
    from .models import PingResult

    log = job_logger or logger
    ensure_user_may_run(user, ip_obj, 'ping')
    ip_str = str(ip_obj.address.ip)
    parent = find_parent_prefix(ip_obj)
    jumphost, fallback = resolve_jumphost(parent, settings)
    count = coerce_ping_count(getattr(settings, 'ping_count', 2))
    timeout = coerce_ping_timeout(settings.ping_timeout)

    with ping_transport(jumphost, fallback, log) as transport:
        data, dns_result = _observe(
            ip_str, count, timeout, transport.session, settings.perform_dns_lookup, settings.get_dns_servers(),
            fallback_used=transport.fallback_used,
        )
    obs = _observation_from(ip_obj, data, dns_result)

    plan = PersistencePlan(prefix=parent, dns_settings=settings, user=user)
    plan.apply(obs, PingResult.objects.filter(ip_address=ip_obj).first())
    state_changes = plan.flush(log) if (plan.to_update or plan.to_create or plan.history) else {}

    return {
        'ip': ip_str,
        'outcome': obs.outcome,
        'is_reachable': obs.outcome is PingOutcome.UP,
        'response_time_ms': obs.response_time_ms,
        'error': obs.error,
        'dns_name': obs.dns_name,
        'dns_status': obs.dns.status,
        'fallback_used': transport.fallback_used,
        'state_changes': state_changes,
        'prefix_id': parent.pk if parent else None,
    }
