# Session Handoff — Deka-DNS

**Last Updated:** 2026-12-07  
**Application:** Deka-DNS (Operator Profile: `deka.net.id` / AS149369)  
**Repository Root:** `/home/dhedhy/Project/Deka-DNS`  
**Project Rules:** [`AGENTS.md`](../AGENTS.md)  
**Design Specification:** [`docs/superpowers/specs/2026-12-05-deka-dns-design.md`](superpowers/specs/2026-12-05-deka-dns-design.md)

Milestones 1 through 5 are implemented end-to-end across the Rust DNS data plane (`deka-edge`), Unbound recursive backend management, Go control plane (`deka-dns`), zero-touch SSH/SFTP provisioner, 6-container Docker lab, and embedded React/TypeScript Web UI (`web/dist/`).

---

## 1. 3-Layer Hybrid Architecture Summary

| Layer | Technology | Binary / Service | Ports / IPC | Primary Responsibilities |
| --- | --- | --- | --- | --- |
| **Data Plane (Hot Path)** | **Rust (`edge/`)** | `deka-edge` (`deka-edge.service`) | `:53` UDP/TCP, `/run/deka-dns/edge.sock` | Ingress RRL/Anti-DDoS, Public Authoritative Reverse DNS (`in-addr.arpa` / `ip6.arpa`, `AA=1`), CIDR PPPoE subnet policy tree, suffix-trie RPZ (merged from all enabled sources) & custom blocklist with `arc-swap` hot-reload, L1 hot cache + `AAAA`/`HTTPS`/`SVCB` anti-leak, non-blocking telemetry ring buffer |
| **Recursive Backend** | **Unbound** | `unbound` (`unbound.service`) | `127.0.0.1:5353`, control `127.0.0.1:8953` | Iterative root resolution (no public forwarders), DNSSEC validation, prefetch, `serve-expired` via Go-managed thin configuration |
| **Control Plane & UI** | **Go (`CGO_ENABLED=0`) + React/TS** | `deka-dns` (`deka-dns.service`) | `:8443` HTTPS (SNI split), optional `:80`/`:443` Block Page | Proxmox-style mTLS cluster & transparent HTTP/WS proxy, SNI-isolated bootstrap/mTLS/browser UI, Argon2id + HS256 RBAC, Lamport/LWW gossip, Komdigi `AXFR`/`IXFR` sync + snapshot compiler, Built-in Block Page, Unbound lifecycle, SQLite `WAL` rollups & Accessed Domains Explorer, SSH/SFTP Provisioner, embedded Web UI (`web/embed.go`) |

---

## 2. Completed Milestones Inventory (Milestones 1–5)

### Milestone 1 — Core Cluster, PKI/mTLS, Storage & Auth/RBAC
Plan: [`docs/superpowers/plans/2026-12-05-01-core-cluster.md`](superpowers/plans/2026-12-05-01-core-cluster.md)
- `cmd/deka-dns/` (`main.go`, `main_test.go`): CLI entrypoints `serve`, `join`, `reset-admin`, and `version`.
- `internal/config/`: Configuration schema, node roles (`rpz_puller`, `rpz_mirror`, `resolver`), and defaults.
- `internal/pki/`: Cluster Root CA, node mTLS certificates, single-port `:8443` SNI TLS separation (`bootstrap.deka.internal`, `<nodeId>.deka.internal`, browser UI), and bootstrap transport.
- `internal/store/`: Pure-Go SQLite (`modernc.org/sqlite`) in `WAL` mode storing peers, policies, users, audit logs, telemetry rollups/raw events, and alerts, with serialized `ApplyPolicyTransform`.
- `internal/auth/`: Argon2id password hashing, HS256 session cookies (`HttpOnly`, `Secure`, `SameSite=Lax`), and RBAC (`admin`, `operator`, `viewer`).
- `internal/cluster/`: Lamport/LWW gossip (`gossip.go`), join workflow (`join.go`), and bootstrap join tokens (`token.go`).
- `internal/api/`: REST API, WebSocket handlers, policy endpoints, transparent HTTP/WebSocket peer proxy (`proxy.go`), cluster fan-out (`fanout.go`), and SPA fallback serving `web.DistFS()`.

### Milestone 2 — Rust DNS Data Plane (`deka-edge`)
Plan: [`docs/superpowers/plans/2026-12-05-02-rust-dns-edge.md`](superpowers/plans/2026-12-05-02-rust-dns-edge.md)
- `edge/Cargo.toml` & `edge/src/`:
  - `server.rs`, `main.rs`, `lib.rs`: Async `tokio` + `hickory-proto` UDP/TCP listener and cold-start snapshot loading from `/var/lib/deka-dns/snapshots/active-edge.bin`.
  - `pipeline.rs`: Packet processing pipeline enforcing zero-open-resolver `REFUSED`, policy evaluation, RPZ filtering, L1 cache, and Unbound forwarding.
  - `rrl.rs`, `policy.rs`, `reverse.rs`, `trie.rs`, `cache.rs`: Response Rate Limiting, CIDR PPPoE subnet policy tree, Public Authoritative Reverse DNS (`AA=1`), suffix-trie domain matcher, and `AAAA`/`HTTPS`/`SVCB` anti-leak `NODATA` responses.
  - `snapshot.rs`, `ipc.rs`, `upstream.rs`, `telemetry.rs`: Zstd binary snapshot parser + `arc-swap` atomic swap, Unix socket `/run/deka-dns/edge.sock` IPC, Unbound upstream client, and non-blocking telemetry ring buffer.

### Milestone 3 — Komdigi RPZ Sync, Snapshot Compiler, Unbound Manager, Block Page & Imperative Sync
Plan: [`docs/superpowers/plans/2026-12-05-03-komdigi-unbound-blockpage.md`](superpowers/plans/2026-12-05-03-komdigi-unbound-blockpage.md)
- `internal/rpz/`: multi-source RPZ (`source.go`: `rpz_sources` policy, no built-in feed) with per-source `AXFR`/`IXFR` sync and bundle building under `rpz/<id>.list.zst`; API `GET /api/v1/local/rpz/sources` and `POST /api/v1/local/rpz/sync` (old `/local/komdigi/*` routes kept for compatibility; stored names `komdigi_config`, `komdigi_sync_state` and the edge IPC field `komdigi_serial` are unchanged on purpose) (`internal/api/` `handleInternalRPZBundle` + `internal/syncer/` handle mTLS cluster mirror distribution).
- `internal/reverse/`: Reverse DNS (`in-addr.arpa` / `ip6.arpa`) management, Auto-PTR template expansion, per-IP overrides, and legacy BIND9 reverse zone importer.
- `internal/edge/`: Deterministic binary snapshot compiler and `/run/deka-dns/edge.sock` IPC client.
- `internal/syncer/`: Imperative policy sync tracking `target_policy_version` vs `applied_policy_version` (`Pending Sync` until **Sync Now**).
- `internal/unbound/`: Go-managed thin `unbound.conf` generation and service lifecycle control.
- `internal/blockpage/`: Built-in `:80`/`:443` walled-garden block page server.
- `internal/diag/`: Implements `RunDig` DNS diagnostics, exposed via HTTP handlers in `internal/api/dns_handlers.go` backing the Web UI diagnostic drawer.

### Milestone 4 — ISP Telemetry Engine, Accessed Domains Explorer & Alerting
Plan: [`docs/superpowers/plans/2026-12-05-04-telemetry-domains-alerts.md`](superpowers/plans/2026-12-05-04-telemetry-domains-alerts.md)
- `internal/telemetry/` & `internal/store/telemetry_store.go`: Non-blocking ingestion from `deka-edge`, Unbound/`/proc` stats collector, hourly Top-K 50,000 domains & 50,000 client IPs (`__other__` overflow bucket), adaptive raw sampling (default 250 rows/s with 100% priority for blocked & `SERVFAIL`/`REFUSED`), Max DB Size Guard (`2 GB` default), and live query stream (`stream.go`); `internal/api/telemetry_handlers.go` exposes keyset-paginated CSV export and `/api/v1/local/ws/queries` (plus `/api/v1/nodes/{nodeID}/ws/queries`).
- `internal/alerts/`: Threshold/health alert evaluator, cluster-aware acknowledgement state, and SSRF-guarded webhook dispatch with secret redaction.

### Milestone 5 — Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI
Plan: [`docs/superpowers/plans/2026-12-05-05-provisioner-lab-webui.md`](superpowers/plans/2026-12-05-05-provisioner-lab-webui.md)
- `internal/provisioner/` & `deploy/systemd/`: Zero-touch SSH/SFTP provisioner (`deka-dns.service`, `deka-edge.service`), legacy BIND9 preflight (`named.conf` + reverse zone discovery), `/etc/bind` backup & PTR import, RAM-only credential handling, async job manager, and live WebSocket provisioning log stream.
- `deploy/docker-lab/`: Self-contained 6-container lab (`docker-compose.yml`, `Dockerfile.node`, `Dockerfile.blank`, `Dockerfile.rpz`, `entrypoint-node.sh`, `mock-rpz/`, `traffic-gen.sh`, `README.md`) simulating `ns1`–`ns4`, `ns5-blank` (legacy BIND9 + SSH), and `mock-rpz` (`AXFR`/`IXFR` + `/bump`, zone `lab-blocklist`, seeded as one example `rpz_sources` entry).
- `web/` (`web/src/`, `web/dist/`, `web/embed.go`): Proxmox-style React 19 + TypeScript + Tailwind + ECharts UI embedded into the Go binary via `//go:embed all:dist`, featuring ID/EN i18n (`web/src/lib/i18n.ts`), typed API client (`web/src/lib/api.ts`, `web/src/lib/types.ts`), shared components (`web/src/components/`), and 11 pages (`web/src/pages/AuthPage.tsx`, `ClusterOverview.tsx`, `NodeDetail.tsx`, `AccessedDomains.tsx`, `KomdigiBlocklist.tsx`, `ClientSubnets.tsx`, `ReverseDNS.tsx`, `BlockPageEditor.tsx`, `ProvisionNode.tsx`, `AlertsWebhooks.tsx`, `UsersAudit.tsx`).

---

## 3. Quick-Start & Quality Gates

### Verified Local Toolchains
- **Go:** `/home/dhedhy/Apps/go-sdk/go/bin/go` (`1.26.x`)
- **Rust:** `RUSTUP_HOME=/home/dhedhy/.rustup`, `CARGO_HOME=/home/dhedhy/.cargo`, `/home/dhedhy/.cargo/bin` (`1.99.x`)
- **Node.js:** `v22.23.1`
- **Docker:** `29.8.0`

### Cross-Stack Build & Verification Gates
```bash
cd /home/dhedhy/Project/Deka-DNS

# 1. Frontend typecheck & production bundle (embedded into Go via web/embed.go)
(cd web && npm run typecheck && npm run build)

# 2. Go tests, vet, and static builds (amd64 + arm64)
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -count=1 -race -v ./...
go vet ./...
CGO_ENABLED=0 go build -o bin/deka-dns ./cmd/deka-dns
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/deka-dns-linux-arm64 ./cmd/deka-dns
./bin/deka-dns version

# 3. Rust format, clippy, and unit/integration tests
export RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo PATH="/home/dhedhy/.cargo/bin:$PATH"
(cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test)

# 4. Docker Lab Compose validation
docker compose -f deploy/docker-lab/docker-compose.yml config -q
```

### Running `deka-dns` Locally
```bash
./bin/deka-dns serve --config /etc/deka-dns/config.yaml
# Other CLI subcommands: join, reset-admin, version
```

### Running the 6-Container Docker Lab
See [`deploy/docker-lab/README.md`](../deploy/docker-lab/README.md) for full details and dev-only credentials.
```bash
docker compose -f deploy/docker-lab/docker-compose.yml up -d --build
docker compose -f deploy/docker-lab/docker-compose.yml ps
./deploy/docker-lab/traffic-gen.sh
# Web UI: https://localhost:18441
# Tear down:
docker compose -f deploy/docker-lab/docker-compose.yml down -v
```

---

## 4. Non-Negotiable Architecture & Security Invariants

1. **Zero Open Resolver:** External/unlisted source IPs always receive `REFUSED` for recursive queries; only explicitly configured Public Authoritative Reverse DNS zones (`*.in-addr.arpa` / `*.ip6.arpa`) answer `any` source IP (`AA=1`).
2. **Zero Downtime on Control-Plane Restart:** `deka-edge` (`:53`) and `unbound` (`127.0.0.1:5353`) run in separate `systemd` units from `deka-dns` (`:8443`) and cold-start from `/var/lib/deka-dns/snapshots/active-edge.bin`.
3. **No Quorum Lockout / No SPOF:** Every node runs identical software and keeps 100% local DNS and local Web UI autonomy even when peers are offline.
4. **Strictly Imperative Policy Sync (`Pending Sync`):** Offline nodes returning online never silently apply policies or reload services; operators explicitly trigger **Sync Now**.
5. **Single-Port `:8443` SNI TLS Separation:** `bootstrap.deka.internal` allows only `POST /api/v1/cluster/join` (`NoClientCert`), `<nodeId>.deka.internal` enforces cluster Root CA mTLS (`RequireAndVerifyClientCert`), and browser/public hosts use `NoClientCert`.
6. **IPv6 & `HTTPS`/`SVCB` Anti-Leak on Blocked Domains:** When a domain is redirected to an IPv4 Block Page without an IPv6 Block Page IP, `deka-edge` returns clean `NODATA` for `AAAA`, `HTTPS` (65), and `SVCB` (64).
7. **Non-Blocking ISP Telemetry & Disk Cap:** DNS packet handling never blocks on telemetry or SQLite; SQLite enforces Top-K 50,000 domains & 50,000 client IPs/hour (`__other__`), adaptive sampling, and Max DB Size Guard (`2 GB` default).
8. **Secrets & File Permissions:** PKI private keys (`0600`), `/run/deka-dns/edge.sock` (`0600` in `0700` dir), Argon2id password hashes, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, and RAM-only SSH provisioning credentials.
