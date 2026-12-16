# Deka-DNS

An ISP-scale, Proxmox-style peer-clustered DNS Recursive Resolver platform built with a **3-layer hybrid architecture**:

1. **Rust Data Plane (`deka-edge`)** — Listens on `:53` UDP/TCP (and optional DoT `:853`). Handles ingress RRL/Anti-DDoS, Public Authoritative Reverse DNS (`*.in-addr.arpa` / `*.ip6.arpa`, `AA=1`), CIDR-based Client/PPPoE Subnet Policies, multi-source RPZ / Custom Blocklist suffix-trie filtering in RAM (atomic `arc-swap` zero-reload hot-swap), L1 hot cache, and non-blocking RAM telemetry ring buffer.
2. **Unbound Recursive Backend (`unbound`)** — Runs locally on `127.0.0.1:5353` with a thin Go-managed config. Performs iterative recursion directly to Root Servers with DNSSEC validation, prefetch, and `serve-expired`.
3. **Go Control Plane (`deka-dns`)** — Single static binary (`CGO_ENABLED=0`) embedding the React/TypeScript Web UI (`//go:embed`) and pure-Go SQLite (`WAL` mode). Handles peer cluster mTLS (`:8443` with SNI split), multi-source RPZ `AXFR`/`IXFR` sync, compiled snapshot distribution to `deka-edge` via `/run/deka-dns/edge.sock`, Built-in Block Page server (`:80`/`:443`), Unbound lifecycle, SSH/SFTP zero-touch VPS provisioner, Accessed Domains telemetry & live WebSocket stream, and Alerting/Webhooks.

## Core Architecture & Security Guarantees

- **Zero Open Resolver:** External/unlisted IPs always receive `REFUSED` for recursive queries. Only explicitly configured Public Authoritative Reverse DNS zones answer `any` source IP (`AA=1`).
- **Zero Downtime on Control-Plane Restart:** `deka-edge` (`:53`), `unbound` (`127.0.0.1:5353`), and `deka-dns` (`:8443`) run as separate `systemd` units. `deka-edge` loads its persisted `/var/lib/deka-dns/snapshots/active-edge.bin` on startup without waiting for `deka-dns`.
- **No Quorum Lockout / No SPOF:** Every node runs identical software and retains 100% local DNS + dashboard autonomy even if cluster peers are offline.
- **Imperative Policy Sync (`Pending Sync`):** Gossip syncs lightweight cluster metadata (`target_policy_version`) only. Nodes coming back online never silently apply policies until an admin clicks **Sync Now**.
- **IPv6 & HTTPS/SVCB Anti-Leak:** Blocked domains with an IPv4 Block Page redirect and no IPv6 Block Page IP return clean `NODATA` for `AAAA`, `HTTPS` (65), and `SVCB` (64) queries.

## Quick Start (Local Docker Lab)

Spin up a 6-container local cluster (`mock-rpz`, `ns1`..`ns4`, `ns5-blank`) for development and testing:

```bash
./deka-lab.sh start
```

- **Web UI:** `https://localhost:18441` (`admin` / `deka-lab-admin`, dev-only)
- **DNS Query:** `dig @127.0.0.1 -p 15301 example.com`
- **Status / Logs / Stop:** `./deka-lab.sh status`, `./deka-lab.sh logs ns1`, `./deka-lab.sh stop`

See [deploy/docker-lab/README.md](deploy/docker-lab/README.md) for full lab details.

## Building from Source

| Component | Commands |
| --- | --- |
| **Web UI (`web/`)** | `cd web && npm ci && npm run typecheck && npm run build` |
| **Go Control Plane (`deka-dns`)** | `go test -race ./... && go vet ./... && CGO_ENABLED=0 go build ./cmd/deka-dns` |
| **Rust Data Plane (`deka-edge`)** | `cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo build --release` |

*(Build `web/` before `go build` so `//go:embed` bundles the latest `web/dist` assets.)*

## Production Deployment & Rolling Updates

For production ISP deployments, run `unbound`, `deka-edge`, and `deka-dns` natively on Linux VPS/bare-metal using `systemd` ([deploy/systemd/](deploy/systemd/)):

- **CI/CD:** [.github/workflows/ci.yml](.github/workflows/ci.yml) validates `web`, `go`, and `rust` on pushes/PRs to `main`; [.github/workflows/release.yml](.github/workflows/release.yml) builds `linux/amd64` and `linux/arm64` binaries + `SHA256SUMS.txt` on `v*.*.*` tags.
- **VPS Updater:** [deploy/update-node.sh](deploy/update-node.sh) fetches releases from GitHub, verifies SHA256 checksums, skips unchanged binaries, backs up to `/var/lib/deka-dns/backups/`, and supports `--rollback`.

See [deploy/README.md](deploy/README.md) for the full production deployment and rolling-update guide.
