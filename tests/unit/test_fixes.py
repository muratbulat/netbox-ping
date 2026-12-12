"""Mocked regressions (no database, no NetBox, no network)."""

import subprocess
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from netbox_ping import utils
from netbox_ping.email import build_digest_email
from tests.conftest import make_event

NOW = datetime(2025, 3, 5, 12, 0, tzinfo=timezone.utc)


def _render(events):
    return build_digest_email(events, [], True, NOW - timedelta(hours=1), NOW, 90)


def _removal(detail):
    event = make_event("ip_removed_stale", detail=detail)
    event.ip_address = None
    return event


def test_email_falls_back_to_detail_address():
    _, html, text = _render([_removal({"ip_address": "192.0.2.10/24", "dns_name": "gone.example.com"})])
    for body in (html, text):
        assert "192.0.2.10 (gone.example.com)" in body
        assert "Unknown" not in body


@pytest.mark.parametrize("detail", [["x"], "text", 5, {}, {"ip_address": None}, {"ip_address": 7}])
def test_email_malformed_detail(detail):
    _, html, text = _render([_removal(detail)])
    assert "Unknown" in html and "Unknown" in text


def test_email_missing_detail():
    event = _removal({})
    event.detail = None
    assert "Unknown" in _render([event])[2]


def _completed(returncode, stderr=""):
    return subprocess.CompletedProcess(["ping"], returncode, stdout="", stderr=stderr)


@pytest.mark.parametrize(
    "stderr",
    [
        "ping: sendmsg: Network is unreachable\n",
        "ping: connect: Network is unreachable\n",
        "ping: sendto: Operation not permitted\n",
    ],
)
def test_ping_send_failure_is_error(stderr):
    with patch("subprocess.run", return_value=_completed(1, stderr)):
        result = utils.ping_host("192.0.2.1")
    assert result["outcome"] is utils.PingOutcome.ERROR
    assert result["is_reachable"] is False


def test_ping_plain_no_reply_is_down():
    with patch("subprocess.run", return_value=_completed(1)):
        assert utils.ping_host("192.0.2.1")["outcome"] is utils.PingOutcome.DOWN


def test_scoped_ipv6_rejected_without_running_ping():
    with patch("subprocess.run") as run:
        result = utils.ping_host("fe80::1%eth0")
    assert result["outcome"] is utils.PingOutcome.ERROR
    assert "scoped" in result["error"]
    run.assert_not_called()


def _resolve(mode, enabled, default, custom, fallback):
    schedule = None if mode is None else SimpleNamespace(ping_mode=mode, custom_jumphost=custom)
    models = MagicMock()
    models.PrefixSchedule.objects.filter.return_value.first.return_value = schedule
    settings = SimpleNamespace(
        ssh_jumphost_enabled=enabled,
        default_jumphost=default,
        ssh_fallback_to_local=fallback,
    )
    with patch.dict(sys.modules, {"netbox_ping.models": models}):
        return utils.resolve_jumphost(object(), settings)


@pytest.mark.parametrize(
    "mode,enabled,default,custom,fallback,expected",
    [
        ("force_local", True, "default", "custom", False, (None, True)),
        ("force_ssh", False, "default", "custom", True, ("custom", False)),
        ("force_ssh", True, "default", None, True, ("default", False)),
        ("follow_global", False, "default", "custom", False, (None, True)),
        ("follow_global", True, "default", "custom", False, ("default", False)),
        ("follow_global", True, "default", None, True, ("default", True)),
        (None, True, "default", None, True, ("default", True)),
        (None, True, None, None, True, (None, True)),
    ],
)
def test_resolve_jumphost_precedence(mode, enabled, default, custom, fallback, expected):
    assert _resolve(mode, enabled, default, custom, fallback) == expected


@pytest.mark.parametrize("mode,enabled", [("force_ssh", False), ("follow_global", True)])
def test_resolve_jumphost_required_but_missing(mode, enabled):
    with pytest.raises(utils.SSHConfigurationError):
        _resolve(mode, enabled, None, None, False)
