# Deka-DNS

[![CI](https://github.com/paradoxicalx/Deka-DNS/actions/workflows/ci.yml/badge.svg)](https://github.com/paradoxicalx/Deka-DNS/actions/workflows/ci.yml)
[![Release](https://github.com/paradoxicalx/Deka-DNS/actions/workflows/release.yml/badge.svg)](https://github.com/paradoxicalx/Deka-DNS/actions/workflows/release.yml)
![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-2024%20Edition-000000?logo=rust)
![React](https://img.shields.io/badge/React-19%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)

**Deka-DNS** is an ISP-scale, Proxmox-style peer-clustered DNS recursive resolver and compliance filtering platform built around a **3-layer hybrid architecture**. It combines a lock-free Rust DNS data plane (`deka-edge`), an iterative Unbound recursive resolver (`unbound`), and a zero-dependency static Go control plane (`deka-dns`) with an embedded bilingual (`EN` / `ID`) Web UI.

---

## Table of Contents

- [Overview & 3-Layer Hybrid Architecture](#overview--3-layer-hybrid-architecture)
- [Non-Negotiable Architecture & Security Guarantees](#non-negotiable-architecture--security-guarantees)
- [Key Features](#key-features)
- [Network Ports & Firewall Matrix](#network-ports--firewall-matrix)
- [Production Installation (Ubuntu 24.04 LTS)](#production-installation-ubuntu-2404-lts)
- [Local Development Lab (Docker)](#local-development-lab-docker)
- [Configuration Reference (`/etc/deka-dns/config.yaml`)](#configuration-reference-etcdeka-dnsconfigyaml)
- [CLI Reference](#cli-reference)
- [API, Monitoring & Integration Reference](#api-monitoring--integration-reference)
- [Building from Source, Testing & CI/CD](#building-from-source-testing--cicd)
- [Project Structure & Related Documentation](#project-structure--related-documentation)
- [Operational Troubleshooting](#operational-troubleshooting)

---

## Overview & 3-Layer Hybrid Architecture

Deka-DNS separates packet-level DNS forwarding, iterative recursion, and cluster/control management into three dedicated OS processes:

1. **Rust Data Plane (`deka-edge`)** — Handles external DNS traffic on `:53` UDP/TCP and optional DNS-over-TLS (`:853`). Executes ingress Response Rate Limiting (RRL), Public Authoritative Reverse DNS (`*.in-addr.arpa` / `*.ip6.arpa`, `AA=1`), CIDR-based Client/PPPoE Subnet ACLs, Local Overrides, Whitelists, Custom Blocklists, and multi-source RPZ filtering in RAM (`arc-swap` atomic snapshots), backed by an L1 hot cache and a non-blocking telemetry ring buffer.
2. **Unbound Recursive Backend (`unbound`)** — Listens strictly on loopback `127.0.0.1:5353` (control socket `127.0.0.1:8953`) with a thin Go-managed drop-in configuration. Performs iterative resolution to Root Servers (or optional `forward-first` upstream forwarders) with DNSSEC validation, prefetch, `serve-expired`, and P50/P95/P99 latency histogram export.
3. **Go Control Plane (`deka-dns`)** — Single `CGO_ENABLED=0` static binary embedding the React/TypeScript Web UI (`//go:embed`) and pure-Go SQLite (`modernc.org/sqlite`, WAL mode). Manages Proxmox-style peer clustering over mTLS (`:8443`), streaming RPZ `AXFR`/`IXFR` sync (up to 35M records), compiled `DEKASNAP` snapshot compilation over `/run/deka-dns/edge.sock`, built-in Walled-Garden Block Page (`:80`/`:443`), automated Let's Encrypt ACME HTTP-01 TLS + DoT reload, Unbound lifecycle, SSH/SFTP VPS provisioning, rolling self-updates, interactive Web Terminal, telemetry rollups, and alerting/webhooks.

```mermaid
flowchart TD
    Clients["ISP Subscribers & External rDNS Queries<br/>:53 UDP/TCP · :853 DoT · :80/:443 Block Page"]
    Admin["Admin / Peer Nodes<br/>:8443 HTTPS & Cluster mTLS (SNI Split)"]

    subgraph Node["Deka-DNS Node (Linux / systemd)"]
        Edge["deka-edge (Rust)<br/>RRL · Authoritative rDNS (AA=1)<br/>Subnet ACL · RPZ Trie (arc-swap) · L1 Cache"]
        Unbound["unbound<br/>127.0.0.1:5353 Recursive<br/>127.0.0.1:8953 Control"]
        Control["deka-dns (Go Control Plane)<br/>Web UI (//go:embed) · SQLite WAL<br/>Gossip · RPZ Sync · Provisioner · ACME · Block Page"]
        IPC["/run/deka-dns/edge.sock<br/>Snapshots · Stats · Telemetry · RELOAD_TLS"]
        Snap["/var/lib/deka-dns/snapshots/<br/>active-edge.bin (+ .lkg backup)"]

        Clients -- "DNS / DoT" --> Edge
        Clients -- "HTTP / HTTPS Block Page & ACME" --> Control
        Admin -- "SNI Routing" --> Control
        Edge -- "Cache Miss / Iterative" --> Unbound
        Control <-- "Unix IPC (0600)" --> Edge
        Control -- "Config + unbound-control" --> Unbound
        Control -- "Atomic Persist" --> Snap
        Edge -. "Cold-Start Load" .-> Snap
    end

    Unbound -- "Iterative Root / Forwarders" --> Internet["Root Servers / Forwarders"]
    Control -- "AXFR / IXFR" --> RPZ["External RPZ Feed(s)<br/>(e.g. Komdigi / Trust+)"]
    Control -- "ACME HTTP-01 / Releases" --> External["Let's Encrypt / GitHub"]
```

---

## Non-Negotiable Architecture & Security Guarantees

1. **Zero Open Resolver:** External or unlisted source IPs always receive `REFUSED` for recursive queries. Only explicitly configured Public Authoritative Reverse DNS zones (`*.in-addr.arpa` / `*.ip6.arpa`) answer any source IP (with `AA=1`).
2. **Zero Downtime on Control-Plane Restart:** `deka-edge` (`:53`), `unbound` (`127.0.0.1:5353`), and `deka-dns` (`:8443`) run in separate `systemd` units. On startup, `deka-edge` immediately loads `/var/lib/deka-dns/snapshots/active-edge.bin` (falling back to `.lkg`) without waiting for `deka-dns`. Control-plane restarts, upgrades, or terminal capability repairs never drop subscriber DNS traffic.
3. **No Quorum Lockout / No SPOF:** Every cluster node runs identical software and retains 100% local DNS resolution and local dashboard autonomy even if all peer nodes are offline.
4. **Strictly Imperative Policy Sync (`Pending Sync`):** Cluster gossip replicates lightweight policy metadata (`target_policy_version`) only. Nodes that were offline never silently reload policies upon reconnection; they display **Pending Sync** until an operator explicitly clicks **Sync Now** (or **Sync All Pending**).
5. **Single-Port `:8443` SNI TLS Separation:**
   - `SNI = bootstrap.deka.internal` → Cluster CA chain (`NoClientCert`, strictly limited to `POST /api/v1/cluster/join`).
   - `SNI = <nodeId>.deka.internal` → Strict peer mTLS (`RequireAndVerifyClientCert` against Cluster Root CA).
   - Browser/public IP or DNS domain → `NoClientCert` (never triggers client-cert browser pop-ups; supports automated Let's Encrypt or custom PEM certificates).
6. **IPv6 & HTTPS/SVCB Anti-Leak on Blocked Domains:** When a domain is blocked with an IPv4 Block Page redirect and no IPv6 Block Page address is configured, `deka-edge` returns clean `NODATA` for `AAAA`, `HTTPS` (65), and `SVCB` (64) queries so dual-stack/modern browsers cannot bypass the block page.
7. **Non-Blocking Telemetry & Bounded Disk Usage:** DNS packet handling in `deka-edge` never blocks on telemetry or SQLite writes. SQLite enforces a Top-K cap (50,000 domains and 50,000 client IPs per hour with `__other__` overflow bucket), adaptive sampling (default max 250 raw rows/s with 100% priority for blocked, `SERVFAIL`, and `REFUSED` queries), and a configurable Max DB Size Guard (default `2 GiB`).

---

## Key Features

### Rust Data Plane (`deka-edge`)
- **Multi-Source RPZ & Blocklists:** Streaming `AXFR`/`IXFR` sync supporting multiple independent RPZ sources (10M+ to 35M records), CNAME chasing across RPZ chains, custom blocklist, global whitelist, and atomic `arc-swap` zero-reload snapshot swaps.
- **Public Authoritative Reverse DNS:** Built-in `*.in-addr.arpa` and `*.ip6.arpa` zones (`AA=1`), SOA/NS/Glue records, customizable auto-PTR templates (`{a}-{b}-{c}-{d}`), per-IP PTR overrides, and one-time BIND9 zone file import.
- **CIDR Client Subnet Policies:** Per-CIDR recursion ACLs, filtering toggles, block action overrides (`NXDOMAIN`, `NODATA`, `CNAME`, or Block Page IP redirect), per-subnet whitelist exceptions, and a live **Refused Clients** monitor to identify unconfigured NAT/PPPoE subnets.
- **Local Overrides & SafeSearch:** Custom `A`/`AAAA`/`CNAME`/`TXT` overrides, one-click Google/YouTube/Bing SafeSearch presets, and bulk RPZ override importer.
- **RRL / Anti-DDoS & L1 Cache:** Per-prefix response rate limiting with slip ratio, L1 hot cache (`--cache-max-entries`), and configurable stale serving (`--serve-stale-secs`).
- **DNS-over-TLS (`:853`):** Built-in `tokio-rustls` listener sharing the node's Let's Encrypt or custom PEM certificate, reloaded live via `RELOAD_TLS` without dropping connections.

### Unbound Recursive Engine
- Managed `unbound` configuration (`/etc/unbound/unbound.conf.d/deka-dns.conf`) with thread count, `msg-cache`/`rrset-cache` sizing, `outgoing-range`, `so-reuseport`, `qname-minimisation`, `prefetch`, `serve-expired`, EDNS buffer sizing, DNSSEC toggle, and optional upstream forwarders (`forward-first`).
- Versioned Unbound configuration snapshots with history inspection, one-click rollback, and live zone/cache flush via `unbound-control`.

### Cluster Management, Security & Operations
- **Zero-Touch Provisioner & Bootstrap Tokens:** Provision new Ubuntu/Debian nodes directly from the Web UI over SSH/SFTP (RAM-only credentials, preflight checks, optional legacy BIND9 config backup + Reverse DNS import, automatic rollback on failure) or generate time/use-limited bootstrap join tokens (`deka-dns join`).
- **Built-In Walled-Garden Block Page (`:80` / `:443`):** Customizable HTML landing page with branding, helpdesk contacts (WhatsApp, Email, URL), live preview, and HTTPS handling modes (`disabled`, `fast_close`, `local_tls`).
- **Automated Domain TLS & Let's Encrypt:** Configure each node's FQDN, issue/auto-renew Let's Encrypt certificates via ACME HTTP-01 (`< 30` days remaining), or upload custom PEM certificates — immediately hot-reloading both `:8443` and DoT `:853`.
- **Interactive Web Terminal:** Admin-only WebSocket PTY shell per cluster node (proxied over mTLS) with quick diagnostic snippets, fullscreen mode, session limits, and automatic Linux capability (`CAP_NET_RAW`) diagnostics + one-click repair if `systemd` blocks `ping`.
- **Rolling System Updates & Power Controls:** Detect GitHub Releases, perform single-node or cluster-wide rolling binary updates (`deka-dns` first, then `deka-edge`) directly from the Web UI, restart individual services (`deka-edge`, `unbound`, `deka-dns`, `all`), or reboot the host VPS.
- **Account Security & RBAC:** Argon2id password hashing, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, optional RFC 6238 TOTP 2FA, three roles (`admin`, `operator`, `viewer`), scoped Bearer API Tokens (`deka_...`), and cluster-replicated Audit Logs.
- **Observability, Simulator & Alerts:** ECharts dashboards (QPS, P50/P95/P99 latency, cache hit ratios, RRL/blocked timelines), Accessed Domains & 30-day Blocked Domains explorer with 1-click whitelist, live WebSocket query stream, DNS Policy Simulator, live `dig` diagnostics, read-only `journalctl` log viewer, Cluster Backup & dry-run Restore, Alert Rules + Webhook notifications, Prometheus `/metrics`, and `/healthz` Anycast probe.

---

## Network Ports & Firewall Matrix

| Port / Socket | Protocol | Owner Process | Exposure | Purpose |
| --- | --- | --- | --- | --- |
| `53` | UDP & TCP | `deka-edge` | Public / Subscribers | Primary DNS listener (recursive for allowed CIDRs, `AA=1` rDNS for all) |
| `853` | TCP (TLS) | `deka-edge` | Public / Subscribers | Optional DNS-over-TLS (DoT) listener (`--listen-dot`) |
| `80` | TCP | `deka-dns` | Public / Subscribers | Built-in Block Page HTTP server + Let's Encrypt ACME `HTTP-01` challenge |
| `443` | TCP | `deka-dns` | Public / Subscribers | Built-in Block Page HTTPS listener (`fast_close` or `local_tls`) |
| `8443` | TCP (TLS) | `deka-dns` | NOC / Cluster Peers | Web UI, REST/WebSocket API, peer cluster gossip/mTLS, and join bootstrap (SNI split) |
| `127.0.0.1:5353` | UDP & TCP | `unbound` | Loopback only | Recursive resolver backend queried exclusively by `deka-edge` |
| `127.0.0.1:8953` | TCP (TLS) | `unbound` | Loopback only | `unbound-control` socket for cache flushes, stats, and reloads |
| `/run/deka-dns/edge.sock` | Unix Socket | `deka-edge` | Local root (`0600` in `0700` dir) | Snapshot push, edge stats, telemetry drain, cache flush, and `RELOAD_TLS` IPC |

> **Recommendation:** In production UFW/firewall policies, allow `53/udp`, `53/tcp`, `853/tcp` (if DoT enabled), `80/tcp`, and `443/tcp` as needed, and restrict `8443/tcp` and `22/tcp` to your NOC management IPs and peer cluster node IPs.

---

## Production Installation (Ubuntu 24.04 LTS)

### Sizing Guidelines
- **CPU:** 2–8+ vCPU (scale with QPS and Unbound thread count)
- **RAM:** Minimum 4 GiB; **8 GiB recommended** when loading large RPZ feeds (e.g., ~10M domains requires ~3.5–4 GiB total node RSS including Unbound & `deka-edge` snapshot tries)
- **Disk:** **16 GB minimum** (accounts for OS, 2 GB SQLite telemetry cap + WAL/VACUUM headroom, RPZ snapshots, and rollback binary backups). Suitable for VMs, bare-metal, and Proxmox LXC containers.

### One-Command Seed Node Installer
Run on a clean **Ubuntu 24.04 Server** (`amd64` or `arm64`):

```bash
curl -fsSL https://raw.githubusercontent.com/paradoxicalx/Deka-DNS/main/deploy/install-ubuntu24.sh | sudo bash
```

With custom flags (recommended for production):

```bash
curl -fsSL https://raw.githubusercontent.com/paradoxicalx/Deka-DNS/main/deploy/install-ubuntu24.sh | sudo bash -s -- \
  --ip 103.180.196.169 \
  --name ns1 \
  --role rpz_puller \
  --admin-user admin \
  --allow-ui-from 203.0.113.0/24
```

<details>
<summary>All installer flags (<code>deploy/install-ubuntu24.sh</code>)</summary>

| Flag | Default | Description |
| --- | --- | --- |
| `--repo <owner/repo>` | `paradoxicalx/Deka-DNS` | GitHub repository for binaries & unit files (`$DEKA_GH_REPO`) |
| `--version <tag\|latest>` | `latest` | Release tag (e.g. `v0.6.2`) or `latest` |
| `--token <gh_token>` | `$GITHUB_TOKEN` | GitHub token for private repositories |
| `--ip <address>` | Auto-detected IPv4 | Node IP written to `advertise_addr` (`<ip>:8443`) |
| `--name <node_name>` | `hostname -s` | Human-readable node name |
| `--role <role>` | `rpz_puller` | Node role: `rpz_puller`, `rpz_mirror`, or `resolver` |
| `--admin-user <username>` | `admin` | Initial Web UI administrator username |
| `--admin-pass <password>` | Auto-generated (20 chars) | Initial administrator password |
| `--allow-ui-from <cidr>` | Open on `:8443` | Restrict UFW access on `:8443` to a specific management CIDR |
| `--skip-ufw` | Disabled | Skip UFW firewall configuration |

</details>

### Joining Additional Cluster Nodes (`ns2`, `ns3`, ...)
1. **Option A — Zero-Touch Web UI Provisioner (Recommended):**
   - Open `https://<seed-ip>:8443` → **Provision Node → SSH Provisioner**.
   - Enter the new VPS IP, SSH credentials (kept strictly in RAM, never written to disk), node name, and role.
   - Run **Preflight** (automatically detects existing BIND9 configs & Reverse DNS zones), then click **Start Provisioning**.
2. **Option B — Manual CLI Join:**
   - Generate a join token under **Provision Node → Join Tokens** (or `POST /api/v1/cluster/join-tokens`).
   - Run `deka-dns join --token <deka_join_...> --name ns2 --advertise <ns2-ip>:8443 --role resolver` on the new node, then start `unbound`, `deka-edge`, and `deka-dns`.

### Enabling HTTPS Domain Certificate & DoT (`:853`)
1. Point an `A`/`AAAA` record (e.g., `ns1.isp.net.id`) directly to the node's public IP (DNS-only, unproxied) and ensure port `80/tcp` is reachable for ACME HTTP-01.
2. In the Web UI, go to **Settings & Tools → Domain & TLS**, select the node, enter the domain & ACME email, enable **DNS-over-TLS (:853)**, save, and click **Issue Let's Encrypt**.
3. Both `:8443` (Web UI) and `:853` (`deka-edge` DoT) switch to the trusted certificate live without dropping `:53` traffic.

### Rolling Upgrades & Rollback
- **Via Web UI:** Go to **System Updates**, check for new releases, and click **Update All Outdated** (updates mirror/resolver nodes first, then the seed node).
- **Via CLI (`deka-update`):**
  ```bash
  sudo deka-update --version latest              # Upgrade to latest GitHub release
  sudo deka-update --version v0.6.2 --dry-run    # Download & verify SHA256 without applying
  sudo deka-update --component deka-edge         # Upgrade only deka-edge or deka-dns
  sudo deka-update --rollback                    # Restore previous .bak binaries & restart
  ```

See [deploy/README.md](deploy/README.md) for detailed multi-node rollout procedures.

---

## Local Development Lab (Docker)

Deka-DNS includes a self-contained 6-container Docker topology (`172.28.0.0/24`) simulating a 4-node DNS cluster (`ns1`–`ns4`), a mock `AXFR`/`IXFR` RPZ primary (`mock-rpz`), and a simulated legacy BIND9 VPS (`ns5-blank`) with SSH for testing zero-touch provisioning.

```bash
./deka-lab.sh start    # Build and launch all 6 containers
./deka-lab.sh status   # Inspect container health
./deka-lab.sh traffic  # Generate allowed, RPZ-blocked, rDNS AA=1, and REFUSED traffic
./deka-lab.sh logs ns1 # Tail logs for a specific service
./deka-lab.sh stop     # Stop containers (preserves volumes)
./deka-lab.sh reset    # Stop containers and wipe volumes
```

- **Web UI (`ns1`):** `https://localhost:18441` (Dev-only credentials: `admin` / `deka-lab-admin`)
- **DNS Test (`ns1`):** `dig @127.0.0.1 -p 15301 example.com`
- **Mock RPZ Control:** `http://127.0.0.1:18080/status`

See [deploy/docker-lab/README.md](deploy/docker-lab/README.md) for topology IPs and live `IXFR` testing examples.

---

## Configuration Reference (`/etc/deka-dns/config.yaml`)

All settings are optional; omitted fields fall back to safe defaults defined in [internal/config/config.go](internal/config/config.go).

```yaml
data_dir: /var/lib/deka-dns
listen_addr: :8443
advertise_addr: 103.180.196.169:8443
node_name: ns1
node_role: rpz_puller # rpz_puller | rpz_mirror | resolver

# Optional static TLS paths for Web UI (overridden if Domain & TLS ACME/custom PEM is active)
custom_tls_cert: ""
custom_tls_key: ""

# Cluster gossip & RPC timeouts
heartbeat_interval: 10s
peer_timeout: 3s # default; Settings & Tools > Cluster Connection overrides it per node (1-30s)

# Data plane & Unbound integration
edge_socket_path: /run/deka-dns/edge.sock
edge_dns_addr: 127.0.0.1:53
unbound_addr: 127.0.0.1:5353
unbound_control_addr: 127.0.0.1:8953
unbound_conf_path: /etc/unbound/unbound.conf.d/deka-dns.conf

# Walled-Garden Block Page HTTP/HTTPS server
block_page_enabled: true
block_page_http_addr: :80
block_page_https_addr: :443

# Telemetry sampling & disk safety limits
telemetry_mode: adaptive # adaptive | full | rollups_only
telemetry_raw_max_per_sec: 250
telemetry_retention_hours: 24 # 1..168
telemetry_max_db_bytes: 2147483648 # 2 GiB
metrics_interval: 5s
alert_eval_interval: 10s

# Security & Provisioning
webhook_allow_private: false
provision_artifacts_dir: /var/lib/deka-dns/artifacts

# GitHub Releases self-updater
update_repo: paradoxicalx/Deka-DNS
update_token: ""
update_install_dir: /usr/local/bin
update_check_interval: 15m # 0 disables automatic checks
```

### Runtime Files & Permissions
- `/etc/deka-dns/config.yaml` (`0600`) — Node configuration file.
- `/var/lib/deka-dns/deka-dns.db` — SQLite database (`WAL` mode) holding policies, peers, users, audit logs, and telemetry rollups.
- `/var/lib/deka-dns/snapshots/active-edge.bin` & `active-edge.bin.lkg` — Compiled binary `DEKASNAP` snapshot & last-known-good fallback for instant zero-dependency startup of `deka-edge`.
- `/var/lib/deka-dns/pki/` — Cluster Root CA, node mTLS keypair (`0600`), and peer trust store.
- `/var/lib/deka-dns/certs/` — Active UI/DoT TLS certificates (`tls-cert.pem`, `tls-key.pem`) managed by ACME or custom upload.
- `/run/deka-dns/edge.sock` (`0600` in `0700` dir) — Control-plane-to-edge Unix IPC socket.

---

## CLI Reference

### `deka-dns` Subcommands
Implemented in [cmd/deka-dns/main.go](cmd/deka-dns/main.go):

- **`deka-dns serve [flags]`** — Starts the control plane, API/Web UI, gossip, RPZ syncer, telemetry ingestor, and optional block page listener:
  - `--config`, `--data-dir`, `--listen`, `--advertise`, `--name`, `--role` (`rpz_puller|rpz_mirror|resolver`)
  - `--edge-socket`, `--edge-dns`, `--unbound-addr`, `--unbound-control`, `--unbound-conf`
  - `--blockpage`, `--blockpage-http`, `--blockpage-https`
- **`deka-dns join [flags]`** — Bootstraps a node into an existing cluster:
  - `--token <deka_join_...>` (required), `--advertise <host:port>` (required), `--data-dir`, `--name`, `--role`
- **`deka-dns reset-admin [flags]`** — Creates or resets an admin password locally:
  - `--data-dir`, `--username` (default `admin`), `--password-stdin` (recommended) or `--password`
- **`deka-dns version`** — Prints build version string.

### `deka-edge` Flags
Implemented in [edge/src/main.rs](edge/src/main.rs):

| Flag | Default | Description |
| --- | --- | --- |
| `--listen-udp <addr>` | `0.0.0.0:53` | UDP DNS listen socket |
| `--listen-tcp <addr>` | `0.0.0.0:53` | TCP DNS listen socket |
| `--listen-dot <addr>` | *(disabled)* | Optional DNS-over-TLS (`0.0.0.0:853`) socket |
| `--dot-cert <path>` | `/var/lib/deka-dns/certs/tls-cert.pem` | DoT certificate chain (PEM) |
| `--dot-key <path>` | `/var/lib/deka-dns/certs/tls-key.pem` | DoT private key (PEM) |
| `--upstream <addr>` | `127.0.0.1:5353` | Local Unbound recursive upstream |
| `--snapshot <path>` | `/var/lib/deka-dns/snapshots/active-edge.bin` | Compiled `DEKASNAP` file |
| `--ipc-socket <path>` | `/run/deka-dns/edge.sock` | Control-plane Unix IPC socket |
| `--cache-max-entries <n>` | `200000` | L1 hot cache entry capacity |
| `--serve-stale-secs <n>` | `60` | Stale serving window when upstream fails |
| `--telemetry-capacity <n>` | `65536` | Bounded non-blocking telemetry ring capacity |

---

## API, Monitoring & Integration Reference

All HTTP endpoints share port `:8443` with SNI TLS separation and Cookie/TOTP session or Bearer API Token (`deka_...`) authentication ([internal/api/server.go](internal/api/server.go)).

| Area | Key Endpoints | Minimum Role |
| --- | --- | --- |
| **Auth & Account** | `GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, `POST /api/v1/auth/login`, `POST /api/v1/auth/change-password`, `/api/v1/auth/totp/*` | Public / Viewer |
| **Health & Metrics** | `GET /healthz`, `GET /api/v1/local/metrics`, `GET /api/v1/local/metrics/prometheus` | Public (`/healthz`) / Viewer |
| **Cluster & Policies** | `GET /api/v1/cluster/overview`, `GET /api/v1/cluster/policies`, `PUT /api/v1/cluster/policies/{key}`, `POST /api/v1/cluster/sync-all-pending` | Viewer / Operator |
| **Node Proxy** | `/api/v1/nodes/{nodeId}/{rest...}` (transparent mTLS proxy to any peer's `/api/v1/local/...`) | Viewer |
| **Telemetry & Explorer** | `GET /api/v1/cluster/telemetry/{summary,domains,queries,refused-clients,export}`, `GET /api/v1/local/ws/queries` | Viewer / Operator |
| **TLS, RPZ & Unbound** | `GET/PUT/POST /api/v1/local/tls/*`, `POST /api/v1/local/rpz/sync`, `POST /api/v1/local/unbound/{apply,rollback/{id},flush}`, `POST /api/v1/local/policy/simulate` | Operator / Admin |
| **Terminal & Power** | `GET /api/v1/local/ws/terminal`, `GET /api/v1/local/terminal/diagnostics`, `POST /api/v1/local/terminal/repair-capabilities`, `POST /api/v1/local/{service/restart,host/reboot}` | Admin |
| **Users, Tokens, Updates, Backup** | `/api/v1/cluster/{users,api-tokens,join-tokens}`, `/api/v1/cluster/updates/*`, `/api/v1/cluster/backup/{export,restore}`, `/api/v1/cluster/provision/*` | Admin |

### Prometheus Scrape Example
Create a read-only `viewer` API token in **Users & Audit → API Tokens**, then configure Prometheus:

```yaml
scrape_configs:
  - job_name: "deka-dns"
    scheme: https
    tls_config:
      insecure_skip_verify: true # omit if using Let's Encrypt on node domain
    metrics_path: /api/v1/local/metrics/prometheus
    authorization:
      type: Bearer
      credentials: "<deka_api_token>"
    static_configs:
      - targets: ["ns1.isp.net.id:8443", "ns2.isp.net.id:8443"]
```

### Anycast / BGP / Load-Balancer Probe
Query `GET https://<node-ip>:8443/healthz` (unauthenticated JSON probe checking `deka-edge`, `unbound`, snapshot version, RPZ domain count, and sync state).

---

## Building from Source, Testing & CI/CD

### Prerequisites
- **Node.js** `22+` (for `web/`)
- **Go** `1.26+` (for `deka-dns`)
- **Rust** stable toolchain (2024 edition, for `deka-edge`)

### Build Order & Quality Gates
Always build the Web UI before building the Go binary so `//go:embed` bundles fresh `web/dist/` assets:

| Component | Quality Gate & Build Commands |
| --- | --- |
| **1. Web UI (`web/`)** | `cd web && npm ci && npm run typecheck && npm run build` |
| **2. Go Control Plane (`deka-dns`)** | `go test -race ./... && go vet ./... && CGO_ENABLED=0 go build -ldflags "-s -w -X main.Version=dev" -o bin/deka-dns ./cmd/deka-dns` |
| **3. Rust Data Plane (`deka-edge`)** | `cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo build --release` |

`Makefile` targets (`make build`, `make build-linux-arm64`, `make test`, `make vet`, `make build-edge`, `make test-edge`, `make lint-edge`) wrap these commands directly.

### CI/CD & Release Workflows
- **[.github/workflows/ci.yml](.github/workflows/ci.yml):** Runs on every push/PR to `main` covering Web UI (`tsc`, `vite build`), Go (`go test -race ./...`, `go vet ./...`, static build), and Rust (`cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`).
- **[.github/workflows/release.yml](.github/workflows/release.yml):** Triggered on `v*.*.*` tags (Semantic Versioning 2.0.0) or manual dispatch; compiles `web/dist`, builds `deka-dns-linux-{amd64,arm64}` and `deka-edge-linux-{amd64,arm64}` with `SHA256SUMS.txt`, and publishes GitHub Release artifacts consumed by `deka-update` and the Web UI updater.

---

## Project Structure & Related Documentation

```text
.
├── cmd/deka-dns/          # CLI entrypoint (serve, join, reset-admin, version)
├── internal/
│   ├── alerts/            # Alert evaluator & webhook dispatcher
│   ├── api/               # HTTP/WebSocket handlers, SNI guard, mTLS node proxy
│   ├── auth/              # Argon2id, session tokens, TOTP 2FA, Bearer tokens, RBAC
│   ├── blockpage/         # Built-in :80/:443 Block Page & ACME HTTP-01 challenge server
│   ├── cluster/           # Lamport gossip, peer manager, cluster join
│   ├── config/            # YAML config schema & validation
│   ├── edge/              # Snapshot compiler & Unix socket IPC client
│   ├── pki/               # Cluster Root CA, SNI TLS config, mTLS peer transport
│   ├── provisioner/       # SSH/SFTP VPS provisioner & BIND9 backup/rDNS importer
│   ├── reverse/           # Authoritative reverse DNS & BIND zone parser
│   ├── rpz/               # Streaming AXFR/IXFR RPZ sync client
│   ├── store/             # Pure-Go SQLite (WAL) store & schema migrations
│   ├── syncer/            # Imperative Sync Now orchestrator
│   ├── telemetry/         # Non-blocking telemetry collector, Top-K rollups, DB cap
│   ├── terminal/          # Interactive PTY spawner & Linux capability diagnostics/repair
│   ├── tlsmanager/        # Let's Encrypt ACME HTTP-01 + custom PEM hot-reload & DoT sync
│   ├── unbound/           # Unbound config renderer, snapshots & unbound-control client
│   └── updater/           # GitHub Releases verifier & rolling self-update coordinator
├── edge/                  # Rust workspace for deka-edge (:53 / :853)
├── web/                   # React 19 + TypeScript + Vite + Tailwind + ECharts + xterm.js UI
├── deploy/
│   ├── install-ubuntu24.sh # One-command Ubuntu 24.04 production installer
│   ├── update-node.sh     # SHA256-verified VPS updater & rollback script
│   ├── systemd/           # Production systemd unit files (deka-dns.service, deka-edge.service)
│   └── docker-lab/        # 6-container local Docker cluster lab
├── docs/                  # Architecture specs, design docs & operational notes
├── CHANGELOG.md           # Version release history
└── AGENTS.md              # Engineering guidelines & architecture invariants
```

### Further Reading
- [CHANGELOG.md](CHANGELOG.md) — Release notes from `v0.1.0` onward
- [deploy/README.md](deploy/README.md) — Production rollout, private repo tokens & rollback guide
- [deploy/docker-lab/README.md](deploy/docker-lab/README.md) — Local 6-container lab topology & test scenarios
- [AGENTS.md](AGENTS.md) — Non-negotiable architectural & security invariants
- [docs/DESIGN.md](docs/DESIGN.md) & [docs/SESSION_HANDOFF.md](docs/SESSION_HANDOFF.md) — Architecture design & technical handoff notes

---

## Operational Troubleshooting

| Symptom | Root Cause | Resolution |
| --- | --- | --- |
| Recursive DNS returns `REFUSED` for subscribers | Client source IP (or NAT public IP) is not listed in **Client Subnets** with `allow_recursion: true`, or node snapshot has not been synced | Check **Client Subnets → Refused Clients** to see the actual source IP reaching `:53`, add the CIDR, and click **Sync Now** |
| Node shows **Pending Sync** after policy edit or reconnect | Imperative sync invariant prevents silent policy reloads | Inspect policy diff under **Node Detail → Logs / Policy Diff** and click **Sync Now** (or **Sync All Pending**) |
| `bash: /usr/bin/ping: Operation not permitted` in Web Terminal | Legacy `deka-dns.service` bounded capabilities to `CAP_NET_BIND_SERVICE` (`CapBnd: 0x400`), stripping `CAP_NET_RAW` | Open the **Terminal** page and click **Repair & Restart Control Plane** (or update `deka-dns.service` and run `systemctl daemon-reload && systemctl restart deka-dns`) |
| RPZ sync fails with `rcode REFUSED` or `NXDOMAIN` | Wrong RPZ zone name entered in **Zone**, upstream primary IP/port ACL blocked, or node firewall blocks `:53` egress | Verify the exact RPZ zone name expected by the provider (separate from upstream server name) and verify with `dig @<rpz-ip> <zone> SOA` from the node |
| Public `dig -x <ip>` returns `SERVFAIL` (`No Reachable Authority`) while local `dig @<node-ip> -x <ip>` returns `PTR` | Parent RIR (`APNIC`/`IDNIC`) delegates `in-addr.arpa` to an NS hostname lacking an `A` record or differing from live `deka-edge` NS/SOA | Ensure the parent delegation `nserver` names resolve via public `A` records (unproxied in Cloudflare) and every delegated NS responds authoritatively (`AA=1`) |
| Let's Encrypt issuance fails | Port `80/tcp` blocked or proxied (e.g., Cloudflare orange cloud) or DNS record does not resolve directly to the node IP | Set the node's FQDN DNS record to **DNS Only**, open `80/tcp` in firewall/UFW, and ensure `block_page_enabled: true` is listening on `:80` |
| Ubuntu installer fails at `:53` bind | `systemd-resolved` stub listener still holds `127.0.0.53:53` | Handled automatically by `install-ubuntu24.sh`; manually set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/` and restart `systemd-resolved` |
