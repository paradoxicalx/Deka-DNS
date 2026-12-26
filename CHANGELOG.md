# Changelog

All notable changes to **Deka-DNS** are documented in this file.
Versioning follows **Semantic Versioning 2.0.0** (`vMAJOR.MINOR.PATCH`).

## [v0.8.0] - 2026-12-26
### Changed
- Telemetry summaries and domain lists over long ranges (7-30 days) are much faster. Finished UTC days are condensed in the background into daily totals, one day per 30s guard tick, newest first; a day that receives late data falls back to hourly rows until it is rebuilt. Results are unchanged.
- Accessed Domains and Blocked Domains show each section as soon as its own data arrives, and paging a table reloads only that table.

## [v0.7.2] - 2026-12-26
### Fixed
- The DB size guard (v0.7.1) could delete every raw query log when a dashboard query was running while it compacted a database file that was over the cap. It now stops and retries on the next tick.

## [v0.7.1] - 2026-12-26
### Fixed
- Healthy nodes were shown as unreachable whenever their own SQLite database was busy. All reads and writes shared one connection, so a dashboard query, telemetry flush, or `VACUUM` also blocked `/api/v1/local/info`, gossip, and login. Control-plane reads, telemetry reads, and writes now use separate connections.
- The DB size guard no longer runs `VACUUM` over and over once the database reaches its cap. It prunes raw query logs at 95% of the cap down to 90% and lets SQLite reuse the freed space.

## [v0.7.0] - 2026-12-26
### Added
- **Peer Timeout setting** (Settings & Tools > Cluster Connection, `GET`/`PUT /api/v1/local/settings/peer-timeout`): raise how long a node waits for other nodes (1-30s) without a restart. The saved value overrides `peer_timeout` in `config.yaml`.

### Changed
- A single heartbeat call waits at most 10s and an interactive cluster telemetry view at most 60s, whatever the peer timeout is.

## [v0.6.1] - 2026-12-17
### Changed
- Simplified the login/setup screen (`AuthPage`) to a minimal centered card without the global header bar, help icon, or extra helper descriptions, and added a password visibility toggle.

## [v0.6.0] - 2026-12-17
### Added
- **Cluster Backup & Restore** (`GET /api/v1/cluster/backup/export`, `POST /api/v1/cluster/backup/restore` with dry-run diff preview and selective key restore).
- **DNS Policy Simulator** (`POST /api/v1/local/policy/simulate` tracing Reverse DNS, Client Subnet ACL, Local Overrides, Whitelists, Custom Blocklist, and streaming RPZ bundles).
- **Telemetry & Disk Retention Settings UI** (`telemetry_config` editor inside Settings & Tools).
- **Prometheus `/metrics` Endpoint** (`GET /api/v1/local/metrics/prometheus` including TLS certificate expiry & DoT metrics) and **Anycast/BGP Health Probe** (`GET /healthz`).
- **Account Security & Automation:** Self-service password change, RFC 6238 TOTP 2FA setup/login verification, and Admin API Bearer Tokens (`deka_...`) with role scoping & revocation.
- **Read-Only Service Log Viewer** (`GET /api/v1/local/logs`) inside Node Detail Logs tab for Operators and Admins.
- **DNS Domain Name, Let's Encrypt ACME HTTP-01 & Custom TLS:** Node DNS domain configuration, automated Let's Encrypt HTTP-01 issuance/renewal (`< 30 days`), custom PEM certificate upload with zero-downtime Web UI (`:8443`) hot-reload, and TLS expiry alert (`tls_cert_expiring`).
- **DNS-over-TLS (`DoT :853`) in `deka-edge`:** Built-in `tokio-rustls` `:853` listener sharing node certificates with live zero-downtime `RELOAD_TLS` Unix IPC hot-swap.

### Changed
- Standardized `v` release tag formatting across cluster UI views.

## [v0.5.1] - 2026-12-17
### Fixed
- Unified all content-area buttons, inputs, dropdowns, segmented tabs, and icon buttons to `36px` (`h-9`).
- Renamed `Terminal VPS` navigation label to `Terminal`.
- Compacted Release Source KPI typography on System Updates.
- Removed redundant main bottom footer and fixed sidebar Update button trigger + interrupted update job recovery.

## [v0.5.0] - 2026-12-17
### Added
- P50/P95/P99 latency percentiles from Unbound histograms and security/incident timelines (`rrl_slips`, `refused_count`).
- ECharts analytics charts across Cluster Overview, Node Detail, Accessed Domains, Blocked Domains, and Client Subnets.

## [v0.4.0] - 2026-12-17
### Added
- BIND9 single-IP production parity: streaming AXFR/IXFR up to 35M records, 128 MiB / 1.5 GiB snapshots, CNAME chasing in `deka-edge`, SafeSearch presets & bulk RPZ override importer, and optional Unbound upstream forwarders.

## [v0.3.0] - 2026-12-17
### Added
- Interactive WebSocket + PTY VPS Terminal (`Terminal` page) proxied securely over cluster mTLS.

## [v0.2.0] - 2026-12-17
### Added
- Multi-node rolling System Updates UI, service restart / host reboot actions, Refused Clients monitor, Blocked Domains 30-day log + 1-click Whitelist, and full `<HelpTip>` coverage.

## [v0.1.0] - 2026-12-16
### Added
- Initial release of Deka-DNS 3-layer hybrid architecture (`deka-edge` Rust data plane, Unbound recursive backend, `deka-dns` Go control plane + embedded Proxmox-style React Web UI) and Ubuntu 24.04 one-command installer.
