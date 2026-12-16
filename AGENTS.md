# AGENTS.md — Deka-DNS

Entry point for any AI agent working in `/home/dhedhy/Project/Deka-DNS`.
Read this file, [docs/SESSION_HANDOFF.md](docs/SESSION_HANDOFF.md), and [docs/superpowers/specs/2026-12-05-deka-dns-design.md](docs/superpowers/specs/2026-12-05-deka-dns-design.md) before making changes.

## 1. Project Overview

**Deka-DNS** is an ISP-scale, Proxmox-style peer-clustered DNS Recursive Resolver platform built with a **3-layer hybrid architecture**:
1. **Rust Data Plane (`deka-edge`):** Listens on `:53` UDP/TCP (and optional DoT `:853`). Handles ingress RRL/Anti-DDoS, Public Authoritative Reverse DNS (`in-addr.arpa` / `ip6.arpa`, `AA=1`), CIDR-based Client/PPPoE Subnet Policies, RPZ (any number of optional, operator-added sources) / Custom Blocklist suffix-trie filtering (3M+ domains in RAM, atomic `arc-swap` zero-reload hot-swap), L1 hot cache, and non-blocking RAM telemetry ring buffer. Runs as an independent `systemd` service (`deka-edge.service`) so control-plane restarts NEVER drop customer DNS traffic.
2. **Unbound Recursive Backend (`unbound`):** Runs locally on `127.0.0.1:5353` only with a thin Go-managed config (~35 lines). Performs battle-tested full iterative recursion directly to Root Servers + DNSSEC validation + prefetch + `serve-expired`.
3. **Go Control Plane (`deka-dns`):** Single static binary (`CGO_ENABLED=0`) embedding the React/TypeScript Web UI (`//go:embed`) and pure-Go SQLite (`modernc.org/sqlite`, `WAL` mode). Handles Proxmox-style peer cluster mTLS (`:8443` with SNI split), multi-source RPZ `AXFR`/`IXFR` sync (no built-in feed: the list of sources starts empty and operators add their own), compiled snapshot distribution to `deka-edge` via `/run/deka-dns/edge.sock`, Built-in Block Page server (`:80`/`:443`), Unbound lifecycle, SSH/SFTP zero-touch VPS provisioner, Accessed Domains telemetry storage & live WebSocket stream, and Alerting/Webhooks.

- **Owner Communication Language:** Indonesian (always reply to the product owner in Indonesian).
- **Repository Language:** English for all code, comments, commit messages, and API contracts. Web UI supports **ID / EN** toggle (keep standard DNS technical terms intact).

## 2. Verified Local Toolchains & Quality Gates

When running outside the owner's login shell, ensure toolchains are on `PATH`:
- Rust (`1.99.1`): `RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo` (`/home/dhedhy/.cargo/bin`)
- Go (`1.26.5`): `/home/dhedhy/Apps/go-sdk/go/bin/go`
- Node.js (`v22.23.1`), Docker (`29.8.0`)

| Component | Quality Gate Commands |
| --- | --- |
| Go (`deka-dns`) | `go test -race ./...` · `go vet ./...` · `CGO_ENABLED=0 go build ./cmd/deka-dns` |
| Rust (`deka-edge`) | `cargo fmt --all -- --check` · `cargo clippy --all-targets -- -D warnings` · `cargo test` |
| Frontend (`web/`) | `npm run typecheck` · `npm run build` |

### Definition of Done
1. **TDD First:** Write a failing test before implementing behavior or fixing a bug.
2. **All Quality Gates Pass:** Never claim a task, build, or test passes without running and observing the command output.
3. **No Silent Scope Drift:** Do not re-introduce BIND9 or general authoritative forward-zone hosting. Legacy BIND9 support is strictly limited to one-time backup + Reverse DNS zone import during migration.
4. **Strict Commit Attribution:** Every git commit MUST use only the repository owner's configured git identity; NEVER include any AI agent or other person as Author, Committer, or `Co-Authored-By` trailer.

## 3. Non-Negotiable Architecture & Security Invariants

1. **Zero Open Resolver:** External/unlisted IPs must ALWAYS receive `REFUSED` for recursive queries. Only explicitly configured Public Authoritative Reverse DNS zones (`*.in-addr.arpa` / `*.ip6.arpa`) answer `any` source IP (with `AA=1`).
2. **Zero Downtime on Control-Plane Restart:** `deka-edge` (`:53`) and `unbound` (`127.0.0.1:5353`) run in separate `systemd` units from `deka-dns` (`:8443`). `deka-edge` loads its last persisted `/var/lib/deka-dns/snapshots/active-edge.bin` on startup without waiting for `deka-dns`.
3. **No Quorum Lockout / No SPOF:** Every node runs identical software and retains 100% local DNS + local dashboard autonomy even when 2/4 or 3/4 cluster peers are offline.
4. **Strictly Imperative Policy Sync (`Pending Sync`):** Gossip syncs lightweight cluster metadata (`target_policy_version`) only. Offline nodes that come back online NEVER silently apply policies or reload services; they display `Pending Sync / Out of Sync` until an admin clicks **Sync Now**.
5. **Single-Port `:8443` SNI TLS Separation:**
   - SNI `bootstrap.deka.internal` → Cluster CA cert chain, `NoClientCert` (only `POST /api/v1/cluster/join` allowed).
   - SNI `<nodeId>.deka.internal` → strict mTLS (`RequireAndVerifyClientCert` against Cluster Root CA).
   - Browser/public IP or hostname → `NoClientCert` (never triggers browser cert pop-up; supports custom/Let's Encrypt UI cert).
6. **IPv6 & HTTPS/SVCB Anti-Leak on Blocked Domains:** When a domain is blocked with IPv4 Block Page redirect and no IPv6 Block Page IP is configured, `deka-edge` MUST return clean `NODATA` for `AAAA`, `HTTPS` (65), and `SVCB` (64) queries so dual-stack/modern browsers cannot bypass the block page.
7. **Non-Blocking ISP Telemetry & Disk Cap:** DNS packet handling in `deka-edge` MUST NEVER block on telemetry or SQLite writes. SQLite enforces Top-K 50,000 domains & 50,000 client IPs per hour (`__other__` overflow bucket), adaptive sampling (default max 250 raw rows/s with 100% priority for blocked & `SERVFAIL`/`REFUSED`), and Max DB Size Guard (`2 GB` default).
8. **Secrets & File Permissions:** PKI private keys (`0600`), IPC socket `/run/deka-dns/edge.sock` (`0600` inside `0700` dir), Argon2id password hashes, `HttpOnly`/`Secure`/`SameSite=Lax` session cookies, and RAM-only SSH provisioning credentials (never persisted to disk).
