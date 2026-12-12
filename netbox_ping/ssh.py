"""
SSH jumphost transport for netbox-ping.

Security model
--------------
* Every ``subprocess.run`` call uses an argument list (never ``shell=True``), a bounded timeout and handles
  ``TimeoutExpired`` / ``OSError``.
* Jumphost fields are validated before use: host (IP address or RFC 1123 hostname), username
  (``^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$``), port (1-65535), key file and known_hosts file (absolute path to a
  regular file that is not world-writable).
* Host keys are always verified (``StrictHostKeyChecking=yes``). Without a configured known_hosts file the default
  user/system known_hosts files are used; if none exists an :class:`SSHConfigurationError` is raised.
* The ControlMaster socket lives in a private directory created with :func:`tempfile.mkdtemp` (mode 0700, owned
  by the current user) and is always cleaned up by :func:`ssh_session`.
* The remote ping command is built only from validated integers and an :func:`ipaddress.ip_address` value and is
  quoted with :func:`shlex.join`; ``--`` separates options from the destination/target everywhere.
* Only host, port and username are ever logged; key material and file paths are not.
"""

import ipaddress
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass

logger = logging.getLogger("netbox.netbox_ping")

__all__ = (
    "SSHConfigurationError",
    "SSHError",
    "SSHSession",
    "SSHTransportError",
    "build_remote_ping_argv",
    "build_remote_ping_command",
    "ssh_session",
    "validate_jumphost",
)

SSH_BINARY = "ssh"
MASTER_START_TIMEOUT = 20
MASTER_STOP_TIMEOUT = 5
CONNECT_TIMEOUT = 10
CONTROL_PERSIST = 120

DEFAULT_KNOWN_HOSTS_CANDIDATES = (
    "~/.ssh/known_hosts",
    "/etc/ssh/ssh_known_hosts",
)

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_HOST_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
# Characters ssh would expand (%) or that make the -o value ambiguous.
_UNSAFE_PATH_CHARS = re.compile(r'[%\s"\'\\]')


class SSHError(Exception):
    """Base class for SSH jumphost errors (message is safe to show to users)."""


class SSHConfigurationError(SSHError):
    """The jumphost configuration is invalid or unsafe; an administrator must fix it."""


class SSHTransportError(SSHError):
    """The SSH connection to the jumphost could not be established or was lost."""


@dataclass(frozen=True)
class JumphostConfig:
    host: str
    port: int
    username: str
    key_file: str
    known_hosts_file: str  # '' means: use the default user/system known_hosts files

    @property
    def destination(self):
        return f"{self.username}@{self.host}"

    @property
    def label(self):
        """Log-safe identification (host, port and user only)."""
        return f"{self.username}@{self.host}:{self.port}"


@dataclass(frozen=True)
class SSHSession:
    """An established ControlMaster session. ``control_path`` lives in a private 0700 directory."""

    config: JumphostConfig
    control_path: str

    @property
    def destination(self):
        return self.config.destination

    @property
    def label(self):
        return self.config.label


# ── Validation ────────────────────────────────────────────────────────────


def validate_host(host):
    """Return ``host`` if it is an IP address or a valid hostname, else raise SSHConfigurationError."""
    if not isinstance(host, str) or not host or host != host.strip():
        raise SSHConfigurationError("Jumphost host is empty or contains whitespace.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    name = host.removesuffix(".")
    if len(name) > 253 or not name or not all(_HOST_LABEL_RE.match(label) for label in name.split(".")):
        raise SSHConfigurationError("Jumphost host is not a valid IP address or hostname.")
    return host


def validate_username(username):
    if not isinstance(username, str) or not _USERNAME_RE.match(username):
        raise SSHConfigurationError('Jumphost username must match [A-Za-z0-9._-]{1,64} and must not start with "-".')
    return username


def validate_port(port):
    if isinstance(port, str) and port.isdigit():
        port = int(port)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise SSHConfigurationError("Jumphost port must be an integer between 1 and 65535.")
    return port


def _validate_file(path, what, *, required):
    """Validate an absolute path to a regular, not world-writable file. Returns '' when optional and empty."""
    if not path:
        if required:
            raise SSHConfigurationError(f"Jumphost {what} is not configured.")
        return ""
    if not isinstance(path, str) or not os.path.isabs(path) or _UNSAFE_PATH_CHARS.search(path):
        raise SSHConfigurationError(f'Jumphost {what} must be an absolute path without spaces or "%".')
    try:
        st = os.stat(path)
    except OSError:
        raise SSHConfigurationError(f"Jumphost {what} does not exist or is not accessible.") from None
    if not stat.S_ISREG(st.st_mode):
        raise SSHConfigurationError(f"Jumphost {what} is not a regular file.")
    if st.st_mode & stat.S_IWOTH:
        raise SSHConfigurationError(f"Jumphost {what} is world-writable; fix its permissions.")
    return path


def _default_known_hosts_available():
    for candidate in DEFAULT_KNOWN_HOSTS_CANDIDATES:
        path = os.path.expanduser(candidate)
        try:
            st = os.stat(path)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size > 0 and not st.st_mode & stat.S_IWOTH:
            return True
    return False


def _check_key_directory(path):
    """If ``PLUGINS_CONFIG['netbox_ping']['ssh_key_directory']`` is set, key files must live inside it."""
    from django.conf import settings as django_settings

    directory = getattr(django_settings, "PLUGINS_CONFIG", {}).get("netbox_ping", {}).get("ssh_key_directory")
    if not directory or not path:
        return
    root = os.path.realpath(directory)
    if os.path.commonpath([root, os.path.realpath(path)]) != root:
        raise SSHConfigurationError("Jumphost key file is outside the allowed ssh_key_directory.")


def validate_jumphost(jumphost):
    """
    Validate an SSHJumpHost instance (or any object with the same attributes).

    Returns a :class:`JumphostConfig`; raises :class:`SSHConfigurationError` with an admin-readable message.
    """
    if jumphost is None:
        raise SSHConfigurationError("No jumphost configured.")
    _check_key_directory(getattr(jumphost, "key_file", ""))
    config = JumphostConfig(
        host=validate_host(getattr(jumphost, "host", "")),
        port=validate_port(getattr(jumphost, "port", 22)),
        username=validate_username(getattr(jumphost, "username", "")),
        key_file=_validate_file(getattr(jumphost, "key_file", ""), "key file", required=True),
        known_hosts_file=_validate_file(getattr(jumphost, "known_hosts_file", ""), "known_hosts file", required=False),
    )
    if not config.known_hosts_file and not _default_known_hosts_available():
        raise SSHConfigurationError(
            f"Jumphost {config.label} has no known_hosts file configured and no default known_hosts file "
            f"(~/.ssh/known_hosts of the NetBox worker user or /etc/ssh/ssh_known_hosts) is available. "
            f"Configure a known_hosts file containing the jumphost host key; host key checking cannot be disabled."
        )
    return config


def validate_destination(destination):
    """Validate a legacy ``user@host`` ssh target string and return it."""
    if not isinstance(destination, str) or destination.count("@") != 1:
        raise SSHConfigurationError("SSH target must be of the form user@host.")
    user, host = destination.split("@")
    return f"{validate_username(user)}@{validate_host(host)}"


def _validate_control_path(path):
    if not isinstance(path, str) or not os.path.isabs(path) or _UNSAFE_PATH_CHARS.search(path):
        raise SSHConfigurationError('SSH control socket path must be absolute and must not contain spaces or "%".')
    return path


# ── Command builders ──────────────────────────────────────────────────────


def _common_options(config):
    opts = [
        "-p",
        str(config.port),
        "-i",
        config.key_file,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"ConnectTimeout={CONNECT_TIMEOUT}",
    ]
    if config.known_hosts_file:
        opts += ["-o", f"UserKnownHostsFile={config.known_hosts_file}"]
    return opts


def build_master_argv(config, control_path):
    return [
        SSH_BINARY,
        "-M",
        "-N",
        "-f",
        "-o",
        f"ControlPath={_validate_control_path(control_path)}",
        "-o",
        f"ControlPersist={CONTROL_PERSIST}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        *_common_options(config),
        "--",
        config.destination,
    ]


def build_remote_ping_command(ip, count, timeout):
    """
    Build the remote shell command string for a ping.

    ``count`` and ``timeout`` must be ints (already validated by the caller); ``ip`` is re-parsed with
    :func:`ipaddress.ip_address`. Anything else raises ``ValueError``.
    """
    for name, value in (("count", count), ("timeout", timeout)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"Invalid ping {name}")
    target = str(ipaddress.ip_address(str(ip)))
    return shlex.join(["ping", "-c", str(count), "-W", str(timeout), "--", target])


def build_remote_ping_argv(ip, count, timeout, *, session=None, ssh_socket=None, ssh_target=None):
    """argv for running ping on the jumphost through an existing ControlMaster."""
    remote_cmd = build_remote_ping_command(ip, count, timeout)
    if session is not None:
        return [
            SSH_BINARY,
            "-o",
            f"ControlPath={_validate_control_path(session.control_path)}",
            "-o",
            "ControlMaster=no",
            *_common_options(session.config),
            "--",
            session.destination,
            remote_cmd,
        ]
    # Legacy (socket path + user@host) form.
    return [
        SSH_BINARY,
        "-o",
        f"ControlPath={_validate_control_path(ssh_socket)}",
        "-o",
        "ControlMaster=no",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "--",
        validate_destination(ssh_target),
        remote_cmd,
    ]


def _sanitize_stderr(stderr, config):
    """Last stderr line, truncated, with configured file paths removed."""
    if not stderr:
        return ""
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    lines = [line.strip() for line in stderr.strip().splitlines() if line.strip()]
    text = lines[-1] if lines else ""
    for path in (config.key_file, config.known_hosts_file):
        if path:
            text = text.replace(path, "<file>")
    return text[:200]


# ── ControlMaster lifecycle ───────────────────────────────────────────────


def start_master(config, control_path):
    """Start a ControlMaster. Raises SSHTransportError on failure (never returns silently on error)."""
    argv = build_master_argv(config, control_path)
    try:
        subprocess.run(argv, check=True, timeout=MASTER_START_TIMEOUT, capture_output=True)
    except subprocess.CalledProcessError as e:
        detail = _sanitize_stderr(e.stderr, config)
        raise SSHTransportError(
            f"SSH connection to jumphost {config.label} failed (exit {e.returncode})"
            + (f": {detail}" if detail else "")
        ) from None
    except subprocess.TimeoutExpired:
        raise SSHTransportError(f"SSH connection to jumphost {config.label} timed out") from None
    except OSError as e:
        raise SSHTransportError(
            f"Could not run ssh client for jumphost {config.label}: {e.strerror or type(e).__name__}"
        ) from None


def stop_master(config, control_path):
    """Ask the ControlMaster to exit and remove the socket. Never raises."""
    try:
        subprocess.run(
            [SSH_BINARY, "-o", f"ControlPath={control_path}", "-O", "exit", "--", config.destination],
            timeout=MASTER_STOP_TIMEOUT,
            capture_output=True,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as e:
        logger.debug(f"Stopping SSH master for {config.label} failed: {type(e).__name__}")
    try:
        os.unlink(control_path)
    except FileNotFoundError:
        pass
    except OSError as e:
        logger.debug(f"Removing SSH control socket failed: {type(e).__name__}")


def _make_private_dir():
    path = tempfile.mkdtemp(prefix="netbox-ping-ssh-")
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        shutil.rmtree(path, ignore_errors=True)
        raise SSHConfigurationError("Could not create a private directory for the SSH control socket.")
    return path


@contextmanager
def ssh_session(jumphost):
    """
    Context manager establishing a ControlMaster to ``jumphost`` and yielding an :class:`SSHSession`.

    Raises SSHConfigurationError (invalid config) or SSHTransportError (connection failed). Cleanup
    (``ssh -O exit``, socket unlink, directory removal) always runs, on success, error, timeout or cancellation.
    """
    config = validate_jumphost(jumphost)
    private_dir = _make_private_dir()
    control_path = os.path.join(private_dir, "cm.sock")
    started = False
    try:
        start_master(config, control_path)
        started = True
        logger.info(f"SSH master to {config.label} established")
        yield SSHSession(config=config, control_path=control_path)
    finally:
        if started:
            stop_master(config, control_path)
        shutil.rmtree(private_dir, ignore_errors=True)
