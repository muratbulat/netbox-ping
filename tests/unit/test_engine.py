"""Unit tests for the ping/DNS/SSH engine (netbox_ping/utils.py, netbox_ping/ssh.py).

subprocess.run and the DNS resolver are mocked — no real pings, SSH connections or DNS queries.
Synthetic addresses only (RFC 5737 / RFC 3849, example.com).
"""

import ipaddress
import os
import stat
import subprocess
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from netbox_ping import ssh, utils
from netbox_ping.utils import (
    DiscoveryTargetLimitError,
    DnsStatus,
    PingOutcome,
    _compute_dns_sync,
    iter_discovery_hosts,
    ping_host,
    resolve_dns,
    resolve_dns_detailed,
    run_bounded,
    usable_host_count,
    validate_discovery_target,
)


def _run(rc, stdout="", stderr=""):
    m = MagicMock()
    m.returncode, m.stdout, m.stderr = rc, stdout, stderr
    return m


# ── ping_host: exit codes and errors ─────────────────────────────────────


@pytest.mark.parametrize("rc,outcome", [(0, "up"), (1, "down"), (2, "error"), (5, "error")])
def test_local_rc(rc, outcome):
    with patch("subprocess.run", return_value=_run(rc)) as m:
        r = ping_host("192.0.2.1")
    assert r["outcome"] == outcome
    assert r["is_reachable"] is (outcome == "up")
    argv = m.call_args[0][0]
    assert argv == ["ping", "-c", "2", "-W", "1", "--", "192.0.2.1"]
    assert m.call_args.kwargs.get("shell") in (None, False)


def test_timeout_and_oserror():
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["ping"], 3)):
        assert ping_host("192.0.2.1")["outcome"] is PingOutcome.TIMEOUT_ERROR
    with patch("subprocess.run", side_effect=FileNotFoundError()):
        r = ping_host("192.0.2.1")
        assert r["outcome"] is PingOutcome.ERROR and "not found" in r["error"]
    with patch("subprocess.run", side_effect=OSError(11, "Resource temporarily unavailable")):
        assert ping_host("192.0.2.1")["outcome"] is PingOutcome.ERROR


def test_invalid_ip_and_injection():
    with patch("subprocess.run") as m:
        assert ping_host("192.0.2.1; rm -rf /")["outcome"] is PingOutcome.ERROR
        assert ping_host("-c 9 192.0.2.1")["outcome"] is PingOutcome.ERROR
    m.assert_not_called()


def test_count_timeout_bounds():
    with patch("subprocess.run", return_value=_run(1)) as m:
        ping_host("2001:db8::1", count=999, timeout=0.2)
    assert m.call_args[0][0][:5] == ["ping", "-c", "20", "-W", "1"]
    with patch("subprocess.run", return_value=_run(1)) as m:
        ping_host("2001:db8::1", count="x", timeout=float("nan"))
    assert m.call_args[0][0][:5] == ["ping", "-c", "2", "-W", "1"]


def test_remote_legacy_rc():
    for rc, oc in [
        (255, PingOutcome.TRANSPORT_ERROR),
        (127, PingOutcome.ERROR),
        (126, PingOutcome.ERROR),
        (1, PingOutcome.DOWN),
        (0, PingOutcome.UP),
    ]:
        with patch("subprocess.run", return_value=_run(rc)) as m:
            r = ping_host("198.51.100.7", ssh_socket="/tmp/x/cm.sock", ssh_target="ops@jump.example.com")
        assert r["outcome"] is oc, rc
        argv = m.call_args[0][0]
        assert argv[-3:] == ["--", "ops@jump.example.com", "ping -c 2 -W 1 -- 198.51.100.7"]
        assert "StrictHostKeyChecking=yes" in argv


def test_remote_bad_target():
    with patch("subprocess.run") as m:
        r = ping_host("198.51.100.7", ssh_socket="/tmp/x/cm.sock", ssh_target="-oProxyCommand=x@h")
    assert r["outcome"] is PingOutcome.ERROR
    m.assert_not_called()


def test_remote_command_builder():
    assert ssh.build_remote_ping_command("2001:db8::5", 3, 2) == "ping -c 3 -W 2 -- 2001:db8::5"
    with pytest.raises(ValueError):
        ssh.build_remote_ping_command("192.0.2.1 && id", 1, 1)
    with pytest.raises(ValueError):
        ssh.build_remote_ping_command("192.0.2.1", "1; id", 1)


# ── SSH jumphost validation and session lifecycle ─────────────────────────


@pytest.fixture
def keyfiles(tmp_path):
    key = tmp_path / "id"
    key.write_text("k")
    key.chmod(0o600)
    kh = tmp_path / "kh"
    kh.write_text("jump.example.com ssh-ed25519 AAAA")
    kh.chmod(0o644)
    return str(key), str(kh)


def _jh(key, kh, **kw):
    d = dict(pk=1, host="jump.example.com", port=22, username="ops", key_file=key, known_hosts_file=kh)
    d.update(kw)
    return SimpleNamespace(**d)


def test_validate_jumphost(keyfiles, tmp_path):
    key, kh = keyfiles
    cfg = ssh.validate_jumphost(_jh(key, kh))
    assert cfg.destination == "ops@jump.example.com"
    for bad in (
        dict(host="-oProxyCommand=x"),
        dict(host="a b"),
        dict(username="-x"),
        dict(username="a;b"),
        dict(port=0),
        dict(port=70000),
        dict(port=True),
        dict(key_file="rel/key"),
        dict(key_file=str(tmp_path)),
        dict(known_hosts_file="/nonexistent/kh"),
    ):
        with pytest.raises(ssh.SSHConfigurationError):
            ssh.validate_jumphost(_jh(key, kh, **bad))
    os.chmod(key, 0o602)
    with pytest.raises(ssh.SSHConfigurationError):
        ssh.validate_jumphost(_jh(key, kh))
    os.chmod(key, 0o600)
    assert ssh.validate_jumphost(_jh(key, kh, host="2001:db8::10")).host == "2001:db8::10"


def test_no_known_hosts(keyfiles):
    key, _ = keyfiles
    with patch.object(ssh, "_default_known_hosts_available", return_value=False):
        with pytest.raises(ssh.SSHConfigurationError, match="known_hosts"):
            ssh.validate_jumphost(_jh(key, ""))
    with patch.object(ssh, "_default_known_hosts_available", return_value=True):
        cfg = ssh.validate_jumphost(_jh(key, ""))
        argv = ssh.build_master_argv(cfg, "/tmp/x/cm.sock")
        assert "StrictHostKeyChecking=yes" in argv
        assert not any("UserKnownHostsFile" in a for a in argv)
        assert not any("StrictHostKeyChecking=no" in a for a in argv)


def test_ssh_session_cleanup(keyfiles):
    key, kh = keyfiles
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        assert kw.get("timeout")
        return _run(0)

    with patch("subprocess.run", side_effect=fake_run):
        with ssh.ssh_session(_jh(key, kh)) as s:
            d = os.path.dirname(s.control_path)
            st = os.stat(d)
            assert stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.getuid()
            assert "IdentitiesOnly=yes" in calls[0] and calls[0][-2:] == ["--", "ops@jump.example.com"]
            r = ping_host("192.0.2.9", session=s)
            assert r["outcome"] is PingOutcome.UP
        assert not os.path.exists(d)
    assert any("-O" in c and "exit" in c for c in calls)
    # Failure in the body also cleans up
    with patch("subprocess.run", side_effect=fake_run):
        with pytest.raises(RuntimeError):
            with ssh.ssh_session(_jh(key, kh)) as s:
                d = os.path.dirname(s.control_path)
                raise RuntimeError
        assert not os.path.exists(d)


def test_ssh_start_failure(keyfiles):
    key, kh = keyfiles
    err = subprocess.CalledProcessError(255, ["ssh"], stderr=f'Load key "{key}": bad\nHost key verification failed.')
    with patch("subprocess.run", side_effect=err):
        with pytest.raises(ssh.SSHTransportError) as ei:
            with ssh.ssh_session(_jh(key, kh)):
                pass
    assert key not in str(ei.value)
    # Transport: fallback True -> local, fallback False -> raise
    with patch("subprocess.run", side_effect=err):
        with utils.ping_transport(_jh(key, kh), True) as t:
            assert t.fallback_used and t.session is None and t.degraded
        with pytest.raises(ssh.SSHTransportError):
            with utils.ping_transport(_jh(key, kh), False):
                pass


# ── Discovery limits and bounded concurrency ──────────────────────────────


def test_discovery_limits():
    net, n = validate_discovery_target("192.0.2.0/24")
    assert n == 254
    validate_discovery_target("10.0.0.0/20")
    with pytest.raises(DiscoveryTargetLimitError):
        validate_discovery_target("10.0.0.0/19")
    with pytest.raises(DiscoveryTargetLimitError):
        validate_discovery_target("2001:db8::/64")
    assert validate_discovery_target("2001:db8::/116")[1] == 4095
    with pytest.raises(DiscoveryTargetLimitError):
        validate_discovery_target("2001:db8::/115")
    with pytest.raises(DiscoveryTargetLimitError):
        validate_discovery_target("10.0.0.0/8", max_targets=10**9)  # hard ceiling
    from django.conf import settings

    with patch.object(settings, "PLUGINS_CONFIG", {"netbox_ping": {"max_discovery_targets": 10**9}}, create=True):
        assert utils.get_max_discovery_targets() == 65536
    with patch.object(settings, "PLUGINS_CONFIG", {"netbox_ping": {"max_discovery_targets": 256}}, create=True):
        with pytest.raises(DiscoveryTargetLimitError):
            validate_discovery_target("192.0.2.0/23")
    assert list(map(str, iter_discovery_hosts(ipaddress.ip_network("192.0.2.0/30")))) == ["192.0.2.1", "192.0.2.2"]
    assert len(list(iter_discovery_hosts(ipaddress.ip_network("192.0.2.0/31")))) == 2
    assert len(list(iter_discovery_hosts(ipaddress.ip_network("192.0.2.1/32")))) == 1
    assert utils.saturate_int(usable_host_count(ipaddress.ip_network("2001:db8::/32"))) == 2147483647


def test_run_bounded_window():
    inflight, peak = 0, 0
    lock = threading.Lock()
    consumed = []

    def gen():
        for i in range(10**12):  # effectively infinite; must be consumed lazily
            consumed.append(i)
            if i >= 200:
                return
            yield i

    def f(i):
        nonlocal inflight, peak
        with lock:
            inflight += 1
            peak = max(peak, inflight)
        time.sleep(0.001)
        with lock:
            inflight -= 1
        if i == 5:
            raise RuntimeError("boom")
        return i

    res, errs = [], []
    n = run_bounded(f, gen(), 4, lambda item, r, e: (errs if e else res).append(item))
    assert n == 200 and len(res) == 199 and errs == [5]
    assert peak <= 4
    assert utils.clamp_workers(10000) == 256 and utils.clamp_workers(0) == 1 and utils.clamp_workers("x") == 100


# ── DNS ───────────────────────────────────────────────────────────────────


def _answer(*names):
    return [SimpleNamespace(target=SimpleNamespace(to_text=lambda n=n: n)) for n in names]


def test_dns_detailed():
    with patch.object(dns.resolver.Resolver, "resolve", return_value=_answer("b.example.com.", "A.example.com.")) as m:
        r = resolve_dns_detailed("192.0.2.5", ["198.51.100.53"])
    assert r.status is DnsStatus.FOUND and r.hostname == "a.example.com"
    assert str(m.call_args[0][0]) == "5.2.0.192.in-addr.arpa."
    for exc, st in [
        (dns.resolver.NXDOMAIN(), DnsStatus.NXDOMAIN),
        (dns.resolver.NoAnswer(), DnsStatus.NO_ANSWER),
        (dns.resolver.LifetimeTimeout(timeout=1, errors=[]), DnsStatus.TIMEOUT),
        (dns.resolver.NoNameservers(), DnsStatus.SERVFAIL),
    ]:
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=exc):
            assert resolve_dns_detailed("192.0.2.5", ["198.51.100.53"]).status is st
            assert resolve_dns("192.0.2.5", ["198.51.100.53"]) == ""
    assert resolve_dns_detailed("nope").status is DnsStatus.INVALID
    assert resolve_dns_detailed("192.0.2.5", ["not-an-ip"]).status is DnsStatus.UNAVAILABLE
    with patch.object(dns.resolver.Resolver, "resolve", return_value=_answer("bad name!.")):
        assert resolve_dns_detailed("192.0.2.5", ["198.51.100.53"]).status is DnsStatus.INVALID


def test_dns_nameservers_used():
    seen = {}

    def fake(self, q, t):
        seen["ns"] = list(self.nameservers)
        seen["lifetime"] = self.lifetime
        return _answer("h.example.com.")

    with patch.object(dns.resolver.Resolver, "resolve", fake):
        assert resolve_dns("192.0.2.5", ["198.51.100.53", ""]) == "h.example.com"
    assert seen["ns"] == ["198.51.100.53"] and seen["lifetime"] <= 5


def test_dns_sync_status():
    s = SimpleNamespace(dns_sync_to_netbox=True, dns_preserve_if_alive=False, dns_clear_on_missing=True)
    for st in (DnsStatus.TIMEOUT, DnsStatus.SERVFAIL, DnsStatus.UNAVAILABLE, DnsStatus.INVALID):
        assert _compute_dns_sync("", True, True, "old.example.com", s, dns_status=st) == (False, "")
    for st in (DnsStatus.NXDOMAIN, DnsStatus.NO_ANSWER):
        assert _compute_dns_sync("", True, True, "old.example.com", s, dns_status=st) == (True, "")
    assert _compute_dns_sync("", True, False, "old.example.com", s, dns_status=DnsStatus.NOT_ATTEMPTED) == (False, "")
