# NetBox Ping NG

![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![NetBox](https://img.shields.io/badge/netbox-4.5%2B-blue.svg)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/netbox-ping-ng.svg)](https://pypi.org/project/netbox-ping-ng/)
[![CI](https://github.com/muratbulat/netbox-ping/actions/workflows/ci.yml/badge.svg)](https://github.com/muratbulat/netbox-ping/actions/workflows/ci.yml)

A NetBox plugin for pinging, discovering, and monitoring IP addresses directly from your NetBox instance.


NetBox Ping NG is a maintained fork of [netbox-ping](https://github.com/DenDanskeMine/netbox-ping) by
Christian Rose (Apache-2.0). The Python module and plugin name remain `netbox_ping`, so configuration, database tables,
permissions and URLs are unchanged. The original author's other work: [NetBox Map](https://github.com/DenDanskeMine/netbox-map),
[website](https://www.danbyte.net/), [demo](https://demo.danbyte.net/).

<img width="960" height="340" alt="banner" src="https://github.com/user-attachments/assets/2254bd0b-7a91-4206-a4e7-81a1e4a3cb73" />

## Features

**Scanning and Discovery**
- Ping individual IPs with one click from any IP address page
- Scan all existing IPs in a prefix, or discover new hosts across entire subnets
- Bulk scan/discover from the prefix list view
- Auto-scan scheduling with per-prefix overrides (Follow Global / Custom On / Custom Off)
- Skip reserved IPs during scans

**Monitoring**

- Stale IP detection -- tag IPs as stale after X failed scans or X days offline
- Auto-remove stale IPs from NetBox after a configurable threshold
- Per-prefix exclusion from stale detection for critical infrastructure
- Ping history with full audit trail per IP
- Quick filter tabs on the Ping Results page (All / Up / Down / Stale / Skipped)

**DNS**
- Automatic reverse DNS lookups with up to 3 configurable servers
- Sync resolved names back to NetBox IPAddress records
- DNS change history tracked per IP

**Notifications**
- Email digest with IP state transition badges (Up -> Down, Down -> Stale, etc.)
- High utilization prefix alerts
- Configurable intervals (5 min to weekly), send on change only option

**Integration**
- Ping Status columns on core IP Address and Prefix tables
- Status tabs on IP Address and Prefix detail pages
- All operations run as background jobs
- REST API for ping results, history, and scan results
- Dark mode compatible

## Screenshots

From upstream netbox-ping; details differ slightly in NG.

### Settings

<img width="2549" alt="Settings page" src="https://github.com/user-attachments/assets/7eb011aa-d210-4b60-912b-bb69aa4679e8" />

### IP Address Ping Tab

<img width="2266" alt="IP ping tab" src="https://github.com/user-attachments/assets/493e4efd-0e65-41fa-93ce-4e51f7822a2a" />

### Prefix Ping Tab

<img width="2256" alt="Prefix ping tab" src="https://github.com/user-attachments/assets/7ed8a9bc-6af6-41ad-94e1-a42688c7455a" />

### Bulk Operations

<img width="2283" alt="Bulk operations" src="https://github.com/user-attachments/assets/149ff73d-0de0-402e-b71c-a070708a317d" />

### Status Badges on Core Tables

<img width="2257" alt="Status badges on IP table" src="https://github.com/user-attachments/assets/f2792d6e-e2a1-4ce4-869e-9a57b574d518" />

<img width="731" alt="Status badges on prefix table" src="https://github.com/user-attachments/assets/45156d3c-d858-4e40-9304-e895ac4897e1" />

## Installation

Do not install it next to the upstream `netbox-ping` package; see [Migrating from netbox-ping](#migrating-from-netbox-ping).

```bash
source /opt/netbox/venv/bin/activate
pip install netbox-ping-ng
```

Add `netbox-ping-ng` to `/opt/netbox/local_requirements.txt` so NetBox upgrades keep it.

Add to `configuration.py`:

```python
PLUGINS = [
    'netbox_ping',
]
```

Apply migrations and restart:

```bash
cd /opt/netbox/netbox
python3 manage.py migrate
sudo systemctl restart netbox netbox-rq
```

### Migrating from netbox-ping

Both packages install the same `netbox_ping` module, so they overwrite each other's files. pip cannot express that
conflict: always **uninstall the old package first**.

1. Back up the database.
2. Stop `netbox` and `netbox-rq`.
3. `pip uninstall -y netbox-ping`, then `pip install netbox-ping-ng`.
4. In `local_requirements.txt`, replace `netbox-ping` with `netbox-ping-ng`.
5. `python3 manage.py migrate`, `collectstatic --no-input`, then start both services.

`PLUGINS`, `PLUGINS_CONFIG`, data and permissions stay as they are. NetBox refuses to start if both packages are
installed. If they were, run `pip uninstall -y netbox-ping netbox-ping-ng` and install `netbox-ping-ng` again:
uninstalling only one of them removes files the other needs. Installing `netbox-ping` *after* `netbox-ping-ng` replaces
the new code with the old one and nothing can detect that, so never list both in `local_requirements.txt`.

### Upgrading

Back up the database, upgrade the package, then run `manage.py migrate` and restart `netbox` and `netbox-rq`.
Migrations `0020` and `0021` are the ones added since netbox-ping 2.7.0; neither changes existing values.

**Housekeeping is now opt-in.** 2.7.0 trims ping history and deletes old scan events automatically; this version
deletes nothing unless you set the following in the NetBox configuration and restart `netbox` and `netbox-rq`:

```python
PLUGINS_CONFIG = {'netbox_ping': {'housekeeping_enabled': True}}
```

If you rely on the retention of 2.7.0, set it when you upgrade. Without it, ping history and scan events grow without
limit, *Ping History Max Records* is not applied and "New" badges do not expire. With it, the recovery job runs when
the worker first starts and then daily, deletes ping history above *Ping History Max Records* (default 50,000; `0`
means unlimited), deletes scan events older than 7 days (including ones never sent by e-mail) and expires "New" badges. Deleted rows can only be recovered
from a database backup. The option can be overridden on the plugin *Settings* page (see
[Plugin settings](#plugin-settings-plugins_confignetbox_ping)). It is independent of automatic IP removal, which is controlled by *Auto-Remove*.

**E-mail digests start at activation.** Migration `0020` adds one column, `email_digest_since`. Digests only include
events recorded since e-mail notifications were switched on; switching them off and on again starts a new boundary.
Installations that already send digests continue from their last delivery. To deliver older unsent events once, tick
*Also send the unsent historical events* when saving the settings (requires unrestricted `ipam.view_ipaddress`); it
can produce a very large message. *Send Digest Now* requires notifications to be enabled.

**Rolling back to netbox-ping 2.7.0:** (`pip uninstall -y netbox-ping-ng`, then `pip install netbox-ping==2.7.0`) first turn off *Auto-Remove*, *Stale Tagging* and e-mail notifications, and take a database
backup. 2.7.0 ignores the digest boundary and sends every unsent event, and the column added by `0020` can stay in
place. 2.7.0 treats
ping errors as down, removes never-seen stale IPs at once, and does not protect assigned, primary, NAT or `protected`
addresses from removal. It also has no `housekeeping_enabled` option. Its recovery job trims ping history and deletes
old scan events as soon as `netbox-rq` starts. To keep those rows, set *Ping History Max
Records* to `0` to stop the trimming. Scan events older than 7 days are deleted by 2.7.0 regardless, so keep the
backup if you need them.

If a migration from a 1.x release fails, do not edit `django_migrations` by hand without a backup and a review of the
actual schema; open an issue with the (sanitized) error instead.

**Behaviour changes after 2.7.0** (review before upgrading):

- Ping, scan, discovery and schedule actions now require write-type permissions (see [Permissions](#permissions)).
  No permissions are granted automatically.
- Viewing ping results and history also requires view permission on the related IP address (scan results: on the prefix).
- SSH jumphost host keys are always verified. A jumphost without a usable `known_hosts` file now fails instead of
  connecting insecurely: put the jumphost key in the configured file first.
- "Force SSH" applies even when the jumphost is disabled globally, and never falls back to local ping.
- With local fallback, a host that does not answer the local ping is reported as unconfirmed, not down.
- Errors (missing `ping`, SSH failure, timeout) no longer count as down.
- Automatic IP removal counts "Remove After Days" from record creation for never-seen IPs, and skips assigned,
  reserved, role-bearing, NAT, primary/OOB and `protected` / `netbox-ping-protect` tagged addresses.
- Discovery is limited to `max_discovery_targets` addresses.
- `max_prefix_size` limits IPv4 prefixes only.

### Plugin settings (`PLUGINS_CONFIG['netbox_ping']`)

Superusers with permission to change the plugin settings can override `max_discovery_targets`, `ssh_max_sessions` and
`housekeeping_enabled` on the *Settings* page (*Maximum discovery targets*, *Maximum SSH sessions*, *Enable
housekeeping*). Overrides are stored in the database and apply to web processes and workers without a restart. Leave
a number empty, or choose *Inherit*, to use the configured value again. Turning housekeeping on requires a
confirmation; saving never deletes anything by itself, the next daily recovery job (or digest) does. The plugin never
writes `configuration.py`. `ssh_key_directory` can only be set in the configuration.

| Key | Default | Meaning |
|---|---|---|
| `max_discovery_targets` | `4096` | Addresses one discovery may enumerate (hard maximum 65536) |
| `ssh_max_sessions` | `8` | Concurrent probes over one jumphost connection; keep below sshd `MaxSessions` |
| `housekeeping_enabled` | `False` | Opt-in retention: daily trim of ping history to the configured maximum, deletion of scan events older than 7 days (also after a digest) and expiry of "New" badges. Only the value `True` enables it |
| `ssh_key_directory` | `''` | If set, jumphost key files must be inside this directory |

Without `ssh_key_directory`, only superusers may set or change a jumphost's key and `known_hosts` paths.
Setting it is recommended. Existing jumphosts keep working until their paths are changed.

## Permissions

Grant these as NetBox object permissions. Constraints on IP addresses and prefixes are honoured.

| Action | Required permissions |
|---|---|
| View results / history | `view_pingresult` / `view_pinghistory` and `ipam.view_ipaddress`; scan results: `view_subnetscanresult` and `ipam.view_prefix` |
| Export | the view permissions above |
| Ping one IP, scan a prefix (also bulk) | `netbox_ping.add_pinghistory` and view on the target |
| DNS name sync by a user-started run | additionally `ipam.change_ipaddress` on the address |
| Discovery (also bulk) | `netbox_ping.add_pingresult` and `ipam.add_ipaddress`, view on the prefix |
| Reset uptime | `change_pingresult` |
| Plugin settings, DNS sync settings, e-mail | `view_pluginsettings` / `change_pluginsettings` |
| Change e-mail recipients, send digest now | additionally unrestricted `ipam.view_ipaddress` |
| Enable or change automatic removal | additionally unrestricted `ipam.delete_ipaddress` and confirmation |
| Per-prefix schedule | `change_prefixschedule` (`add_prefixschedule` for a new one) |
| Enable scheduled scans in a schedule | `add_pinghistory`, plus unrestricted `ipam.change_ipaddress` / `ipam.delete_ipaddress` when DNS sync / auto-remove is on |
| Turn on auto-discover, DNS sync or DNS clearing globally | unrestricted `ipam.add_ipaddress` / `ipam.change_ipaddress` |
| Enable discovery in a schedule | as for discovery, unrestricted `ipam.add_ipaddress` |
| Remove a stale exclusion | unrestricted `ipam.delete_ipaddress` |
| SSH jumphosts | `view` / `add` / `change` / `delete_sshjumphost` (treat as administrator-only) |

Scheduled jobs have no user and run as the plugin's system actor, within what an administrator configured.

## Troubleshooting

- **Job failed: "Could not check ..."**: an execution or SSH error, not a down host. The job log names the cause.
- **SSH jumphost configuration error**: check that the key and `known_hosts` files exist, are readable by the worker
  user and are not world-writable.
- **Discovery refused**: discover smaller child prefixes, or raise *Maximum discovery targets*.

## Configuration

All settings are in **Plugins > Ping > Settings**.

### DNS

| Setting | Description |
|---------|-------------|
| DNS Servers (1-3) | Custom nameservers for reverse lookups |
| Sync DNS to NetBox | Write resolved names back to IPAddress.dns_name |
| Clear DNS on Missing | Clear DNS field when lookup returns empty |
| Preserve DNS if Alive | Keep existing DNS if host is up but lookup fails |

### Auto-Scan

| Setting | Description |
|---------|-------------|
| Auto-Scan / Auto-Discover | Enable recurring scans with configurable interval |
| Min Prefix Length | Only scan prefixes of this size or smaller (default: /24) |
| Per-Prefix Overrides | Follow Global, Custom On, or Custom Off per prefix |

Available intervals: 5 min, 15 min, 30 min, hourly, 6h, 12h, daily, weekly.

### Stale IP Detection

| Setting | Description |
|---------|-------------|
| Enable Stale Tagging | Tag IPs as stale when thresholds are met |
| Scans Threshold | Consecutive failed scans before tagging (0 = ignore) |
| Days Threshold | Days since last seen before tagging (0 = ignore) |
| Enable Auto-Remove | Delete stale IPs after a separate days threshold |
| Remove After Days | Days since last seen before deletion |

Per-prefix exclusion is available on each prefix's Ping Status tab.

### Email Notifications

Uses NetBox's existing `EMAIL` settings from `configuration.py`. Digests include the events recorded since notifications were
switched on (see [Upgrading](#upgrading)).

If PostgreSQL is reached through PgBouncer, use **session pooling**. Digest delivery holds a session-level advisory lock, as
NetBox core does; with transaction pooling the lock can stay behind and later digests are skipped.

| Setting | Description |
|---------|-------------|
| Recipients | Comma-separated email addresses |
| Digest Interval | How often to send (5 min to weekly) |
| Include Details | Show per-IP state transitions grouped by prefix |
| Utilization Threshold | Alert on prefixes at or above this % (0 = disabled) |
| Send on Change Only | Skip sending if nothing happened |

Emails show state transitions per IP (e.g. Up -> Down, Down -> Stale, Stale -> Deleted) so you can see the current state at a glance.

## Device and virtual machine status

Add the *Ping Status* column with **Configure Table** on the Device or Virtual Machine list (it is not shown by
default). It combines the stored ping results of the object's own addresses: the primary IPv4/IPv6 and every address
on its enabled interfaces. Out-of-band addresses, shared addresses (anycast, VIP, VRRP, HSRP, GLBP, CARP), disabled
interfaces and, for virtual machines, the host's addresses are not counted.

| Badge | Meaning |
|-------|---------|
| Up | At least one address answered and none is confirmed down |
| Partial | Some answered, some are confirmed down |
| Down | Every address is confirmed down |
| Unknown | Nothing answered and the results are incomplete or skipped |
| Not checked | No address has been checked yet |
| No IP | No eligible address |

These are the **last known ICMP results**, not live checks, and say nothing about power state; the NetBox *Status*
field is unaffected. The tooltip lists each address with interface, round-trip time and time of the last check.
Addresses and results you may not view are left out (a result you may not view counts as not checked). Click the
column header to sort: ascending lists Down, Partial, Unknown, Not checked, Up, then No IP. Sorting reads every object
in the filtered list, so it takes longer on large inventories. The column cannot be filtered, and nothing is loaded
while it is hidden.

## Navigation

| Menu Item | Description |
|-----------|-------------|
| Plugins > Ping > Ping Results | Current state of all tracked IPs with quick filter tabs |
| Plugins > Ping > Ping History | Full audit trail of all ping checks |
| Plugins > Ping > Scan Results | Per-prefix scan summaries with utilization |
| Plugins > Ping > Settings | All plugin configuration |

## Performance

Concurrent pings per job defaults to 100 threads. To go higher (~240+), raise the file descriptor limit:

```ini
# /etc/systemd/system/netbox-rq.service
[Service]
LimitNOFILE=65535
```

```bash
sudo systemctl daemon-reload
sudo systemctl restart netbox-rq
```

## Requirements

- NetBox 4.5 to 4.7 (tested: 4.5.10, 4.6.10, 4.7.7)
- Python 3.12+
- `ping` command on the server ( iputils-ping )
- `netbox-rq` worker running

## Development

```bash
git clone https://github.com/muratbulat/netbox-ping.git
cd netbox-ping
pip install -e .
```

## License

Apache License 2.0 -- see [LICENSE](LICENSE). Original work by Christian Rose and the netbox-ping contributors.

## Support

[Open an issue](https://github.com/muratbulat/netbox-ping/issues) on GitHub.
