# Changelog

## 3.1.0 (2026-12-14)

### Added
- Optional *Ping Status* column on the Device and Virtual Machine tables, aggregated from the stored results of the
  object's own addresses (no new tables, jobs or probes). Click the column header to sort the whole list.
- *Maximum discovery targets*, *Maximum SSH sessions* and *Enable housekeeping* on the Settings page (superusers).
  They override `PLUGINS_CONFIG` without a restart; an empty value or *Inherit* returns to the configured value.
- Read-only status of `ssh_key_directory` for superusers.
- Migration `0021` (three nullable columns; no data is changed).

### Changed
- Redesigned Settings page: compact cards, short labels and tooltips instead of explanatory paragraphs and banners.
  History retention settings are under *Data retention*.
- Package classifier is now `Production/Stable`.

## 3.0.0 (2026-12-12)

First release of **NetBox Ping NG**, a maintained fork of netbox-ping 2.7.0 by Christian Rose.

### Changed
- The distribution is now `netbox-ping-ng`. The module `netbox_ping`, app label, database tables, permissions, URLs,
  API endpoints and plugin configuration are unchanged. Uninstall `netbox-ping` before installing.
- **Breaking:** housekeeping (history trimming, scan event pruning, "New" badge expiry) is opt-in through
  `housekeeping_enabled`.
- **Breaking:** e-mail digests include only events recorded since notifications were switched on; older unsent events
  are sent only on explicit request.
- **Breaking:** actions require write-type permissions, and viewing results requires access to the related address or prefix.
- **Breaking:** SSH jumphost host keys are always verified.
- Errors and unconfirmed results no longer count as "down".

### Added
- Turkish translation.
- SSH jumphost transport hardening.
- Test suite against real NetBox, and CI for NetBox 4.5, 4.6 and 4.7.
- Migration `0020` (`email_digest_since`).

### Fixed
- Safety limits for automatic IP removal (assigned, primary, NAT and protected addresses are kept).
- Permission, IPv6, job scheduling and digest delivery defects. See the upgrade notes in the README.
