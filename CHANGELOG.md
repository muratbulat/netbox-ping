# Changelog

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
