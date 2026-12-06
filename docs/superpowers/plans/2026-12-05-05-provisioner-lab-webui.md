# Deka-DNS Milestone 5: Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the final operator experience and integration infrastructure of Deka-DNS: (1) Zero-Touch SSH/SFTP Provisioner with preflight checks, safe legacy BIND9 tarball backup + Reverse DNS zone extraction + automatic rollback, and separate `deka-edge.service` / `deka-dns.service` systemd units; (2) full 4-node + blank-VPS + mock Komdigi `AXFR`/`IXFR` Docker Lab (`deploy/docker-lab/`); and (3) an embedded Proxmox-style React/TypeScript/Tailwind/ECharts Web UI (`web/dist/` embedded via `//go:embed all:dist`) featuring **ID / EN** i18n, Dark/Light themes, contextual *"Apa fungsi opsi ini?"* tooltips, Accessed Domains Explorer + Live WS, Komdigi/PPPoE/PTR/Block Page editors, SSH Live Log Terminal, and Alert Center.

**Architecture:** The Go provisioner operates exclusively through an injectable `RemoteSession` interface (implemented over `golang.org/x/crypto/ssh` + `github.com/pkg/sftp`) so every preflight, upload, systemd unit setup, verification, and BIND9 rollback path is tested deterministically under `-race` without real VPS hardware, while `JobManager` keeps all SSH credentials and join secrets strictly in RAM, zeroes them after use, and redacts them before API/WebSocket streaming. Meanwhile, `deploy/docker-lab/` pairs a real `miekg/dns` `mock-komdigi` primary with 4 clustered nodes (`ns1`–`ns4`) and a blank SSH root target (`ns5-blank`). Finally, the Vite + React 19 + TypeScript SPA in `web/` compiles cleanly to `web/dist/` (with `<title>Deka-DNS</title>` preserved for `TestBootstrapIsolationPolicyVersionAndSPA`) and embeds directly into the single static `CGO_ENABLED=0` `deka-dns` binary.

**Tech Stack:** Go `1.26+` (`CGO_ENABLED=0`), `golang.org/x/crypto/ssh`, `github.com/pkg/sftp`, `github.com/gorilla/websocket`, `github.com/miekg/dns`; Node `v22+` (`React`, `TypeScript`, `Vite`, `Tailwind CSS`, `ECharts`, `lucide-react`); Docker Compose v2+.

**Spec:** [docs/superpowers/specs/2026-12-05-deka-dns-design.md](../specs/2026-12-05-deka-dns-design.md)

### Milestone Roadmap (5 Independent Plans)
1. **Plan 1 (Complete):** Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)
2. **Plan 2 (Complete):** Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)
3. **Plan 3 (Complete):** Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)
4. **Plan 4 (Complete):** ISP Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)
5. **Plan 5 (this document):** Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)

## Global Constraints

- **Workspace & Toolchains:** Project root `/home/dhedhy/Project/Deka-DNS`; Go `1.26.5` (`/home/dhedhy/Apps/go-sdk/go/bin/go`, `CGO_ENABLED=0`); Rust `1.99.1` (`RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo`, `/home/dhedhy/.cargo/bin`); Node `v22.23.1` (`npm`); Docker `29.8.0` + Compose `v5.5.1`.
- **RAM-Only SSH & Bootstrap Credentials (Architecture Invariant #8):** Passwords, SSH private keys, passphrases, and join tokens MUST NEVER be persisted to SQLite, disk files, audit log `detail_json`, job structs, or HTTP/WebSocket responses/logs, and byte/string copies in `TargetSpec` must be cleared immediately after dial (`ClearSecrets`).
- **Separate Systemd Units (Architecture Invariant #2):** `deploy/systemd/deka-edge.service` (`:53`) and `deploy/systemd/deka-dns.service` (`:8443`) MUST remain independent `systemd` services so restarting `deka-dns` never interrupts DNS resolution, and `deka-edge` starts with `/var/lib/deka-dns/snapshots/active-edge.bin`.
- **No BIND9 Runtime Scope Drift:** Legacy BIND9 support is strictly limited to tarball backup (`/var/lib/deka-dns/backups/pre-migration-bind9-<ts>.tar.gz`), read-only Reverse DNS (`*.in-addr.arpa` / `*.ip6.arpa`) extraction/import during migration, disabling `bind9`/`named`, and automatic BIND9 rollback if post-deploy DNS/heartbeat verification fails.
- **Admin-Only Provisioning & WebSocket Origin Security:** Every `/api/v1/cluster/provision/*` HTTP and WebSocket route requires `auth.RoleAdmin`, `/api/v1/cluster/provision/jobs/{id}/ws` MUST enforce `checkWebSocketOrigin(r)`, and `api.NewServer(...)` preserves its existing signature via `Server.SetProvisioner(jm *provisioner.JobManager)`.
- **Embedded Frontend Hygiene:** `.gitignore` ignores `web/node_modules/`; `web/dist/index.html` retains `<title>Deka-DNS</title>` so `TestBootstrapIsolationPolicyVersionAndSPA` stays green; `npm run typecheck` (`tsc --noEmit`) and `npm run build` (`vite build`) must succeed cleanly without errors, and `web/dist/` is embedded via `//go:embed all:dist`.
- **Strict Commit Attribution:** Every git commit MUST use only the repository owner's configured git identity (`Dedy S.N Putra <paradoxical.attack@gmail.com>`); NEVER include any AI agent or other person as Author, Committer, or `Co-Authored-By` trailer.

## Review Focus

1. **RAM-only SSH credentials, shell-injection safety & BIND9 auto-rollback:** Verify zero credential/secret persistence in jobs/logs/audit/DB, safe `shellQuote` on all remote commands, SFTP uploads with strict permissions (`0600`/`0755`), and full BIND9 service/backup restoration on failed post-provision verification. *(Pinned in Task 1 & Task 2)*
2. **Admin RBAC, WS Origin guard & `SetProvisioner` compatibility:** Non-admin (`viewer`/`operator`) receives `403` on provision endpoints, cross-origin WS receives `403`, nil provisioner returns `503 SERVICE_UNAVAILABLE`, and `api.NewServer` remains unchanged. *(Pinned in Task 2)*
3. **Docker Lab (`ns1`–`ns4`, `ns5-blank`, `mock-komdigi` AXFR/IXFR) & compose validation:** `mock-komdigi` serves valid `AXFR`/`IXFR` DNS responses + HTTP `/bump` SOA serial increments, `docker compose config` passes cleanly, and entrypoint/traffic scripts use valid flags and ports. *(Pinned in Task 3)*
4. **Web UI API contract fidelity, ID/EN i18n, XSS-safe Block Page preview & WS cleanup:** All TypeScript API types and fetch paths match exact Milestone 1–4 handlers, role-based UI actions respect `admin`/`operator`/`viewer`, Block Page preview uses `<iframe sandbox="" srcDoc={...}>`, and WebSocket hooks clean up cleanly on unmount/tab switch. *(Pinned in Tasks 4–7)*
5. **Production `web/dist` embedding & full cross-stack quality gates:** `npm run typecheck && npm run build` emits `web/dist/` cleanly, `CGO_ENABLED=0` `amd64`+`arm64` binaries serve the built SPA, and full Go + Rust + Docker checks pass with clean git status. *(Pinned in Task 8)*

---

## File Map

- Modify: `go.mod`, `go.sum`, `.gitignore` — Add `github.com/pkg/sftp`; ignore `web/node_modules/`.
- Create: `deploy/systemd/deka-edge.service`, `deploy/systemd/deka-dns.service` — Independent systemd unit templates.
- Create: `internal/provisioner/types.go`, `internal/provisioner/ssh_client.go`, `internal/provisioner/preflight.go`, `internal/provisioner/provisioner.go`, `internal/provisioner/provisioner_test.go` — SSH/SFTP client, distro/arch/BIND9/port preflight, zero-touch deploy, and automatic BIND9 rollback.
- Create: `internal/provisioner/jobs.go`, `internal/provisioner/jobs_test.go`, `internal/api/provision_handlers.go`, `internal/api/provision_handlers_test.go`, Modify: `internal/api/server.go`, `internal/config/config.go`, `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go` — Async RAM-only `JobManager`, live WS log broadcaster, `admin` REST endpoints, `SetProvisioner`, and node startup wiring.
- Create: `deploy/docker-lab/mock-komdigi/main.go`, `deploy/docker-lab/mock-komdigi/main_test.go`, `deploy/docker-lab/Dockerfile.komdigi`, `deploy/docker-lab/Dockerfile.node`, `deploy/docker-lab/Dockerfile.blank`, `deploy/docker-lab/entrypoint-node.sh`, `deploy/docker-lab/traffic-gen.sh`, `deploy/docker-lab/docker-compose.yml`, `deploy/docker-lab/README.md` — 4-node + blank-VPS + mock-komdigi lab.
- Create/Update: `web/package.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/index.html`, `web/src/**`, `web/dist/**` — Full embedded Proxmox-style React + TypeScript + Tailwind + ECharts NOC dashboard (`ID / EN` + Dark/Light).
- Modify: `docs/SESSION_HANDOFF.md` — Final project state summary after Milestone 5 completion.

---

### Task 1: Systemd Units & Zero-Touch SSH/SFTP Provisioner Engine

**Files:**
- Modify: `go.mod`, `go.sum`
- Create: `deploy/systemd/deka-edge.service`, `deploy/systemd/deka-dns.service`
- Create: `internal/provisioner/types.go`, `internal/provisioner/ssh_client.go`, `internal/provisioner/preflight.go`, `internal/provisioner/provisioner.go`
- Test: `internal/provisioner/provisioner_test.go`

**Interfaces:**
- Consumes: `golang.org/x/crypto/ssh`, `github.com/pkg/sftp`, `internal/unbound.AutoTuneConfig`, `internal/unbound.RenderConfig`, `internal/reverse.ParseBINDReverseZone`
- Produces:
  - `package provisioner`:
    - `type TargetSpec struct` (`Host`, `Port`, `Username`, `Password`, `PrivateKeyPEM`, `Passphrase`, `HostKeyFingerprint`, `TrustHostKey`, `NodeName`, `AdvertiseAddr`, `NodeRole`, `JoinToken`, `BinaryArch`, `EnableFirewall`, `RollbackOnFailure`; JSON/redaction safe with `RedactedSummary()` and `ClearSecrets()`)
    - `type PreflightReport struct` (`Host`, `Distro`, `PackageManager`, `Arch`, `Bind9Detected`, `Bind9ServiceName`, `ReverseZoneFiles []string`, `Port53Busy`, `Port80Busy`, `Port443Busy`, `UnboundInstalled`, `Warnings []string`)
    - `type ProvisionResult struct` (`NodeName`, `Arch`, `Bind9BackupPath`, `ImportedReverseZones []reverse.BindImportResult`, `RollbackPerformed bool`, `Status string`)
    - `type RemoteSession interface` (`Run(ctx, cmd) (stdout, stderr string, err error)`, `UploadBytes(ctx, remotePath string, data []byte, mode os.FileMode) error`, `UploadFile(ctx, localPath, remotePath string, mode os.FileMode) error`, `DownloadFile(ctx, remotePath string, maxBytes int64) ([]byte, error)`, `Close() error`)
    - `type SessionDialer interface { Dial(ctx context.Context, spec TargetSpec) (RemoteSession, error) }` + real `SSHDialer` implementation (`golang.org/x/crypto/ssh` + `sftp`, SHA-256 fingerprint pinning with explicit `TrustHostKey` opt-in, host key callback never silently bypassing mismatches!)
    - `func ShellQuote(s string) string` (POSIX single-quote escaping preventing shell injection)
    - `func RunPreflight(ctx context.Context, sess RemoteSession, host string, logFn func(string)) (PreflightReport, error)`
    - `func ProvisionNode(ctx context.Context, cfg EngineConfig, sess RemoteSession, spec TargetSpec, pre *PreflightReport, verifyFn VerifyFunc, logFn func(string)) (ProvisionResult, error)` (handles BIND9 backup tarball, read-only reverse zone extraction via `ParseBINDReverseZone`, stopping `bind9`/`named`, installing `unbound` + loopback config via `RenderConfig`, uploading `deka-edge`/`deka-dns` binaries & systemd unit files, `deka-dns join`, starting both services, firewall rules if enabled, running `verifyFn` DNS+heartbeat check, and **automatic rollback to BIND9 backup if verification fails**!)

- [ ] **Step 1: Add `github.com/pkg/sftp` and write failing tests in `internal/provisioner/provisioner_test.go`**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go get github.com/pkg/sftp`
Pin **Review Focus #1**:
1. Mock `RemoteSession`: blank Ubuntu/Debian `amd64` node without BIND9 -> preflight clean, uploads binaries + systemd units (`deka-edge.service` before `deka-dns.service`), runs `deka-dns join` safely shell-quoted, passes verification, `ClearSecrets()` zeroes sensitive fields.
2. Legacy BIND9 `arm64` node (`bind9` active + `196.180.103.in-addr.arpa` zone file present): creates `/var/lib/deka-dns/backups/pre-migration-bind9-*.tar.gz`, extracts `ImportedReverseZones`, stops `bind9`, deploys Deka-DNS, and succeeds.
3. Failed post-deploy verification with existing BIND9: automatically restores `/var/lib/deka-dns/backups/pre-migration-bind9-*.tar.gz`, stops/disables `deka-edge` & `deka-dns`, re-enables & restarts `bind9`, sets `RollbackPerformed = true`, and returns explicit error!
4. Verify `ShellQuote` escapes injection payloads (`"; rm -rf /"`), host-key mismatch rejects dial unless pinned fingerprint matches, and `RedactedSummary` / logs never contain password/key/join token!

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/provisioner/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `deploy/systemd/*.service` and `internal/provisioner/{types,ssh_client,preflight,provisioner}.go`**

Ensure `deploy/systemd/deka-edge.service` runs `/usr/local/bin/deka-edge` (independent of `deka-dns.service`!) with `Restart=always`, `CAP_NET_BIND_SERVICE` / root, and `deka-dns.service` runs `/usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml`.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/provisioner/... && go vet ./internal/provisioner/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum deploy/systemd/ internal/provisioner/types.go internal/provisioner/ssh_client.go internal/provisioner/preflight.go internal/provisioner/provisioner.go internal/provisioner/provisioner_test.go
git commit -m "feat(provisioner): add SSH/SFTP provisioner, BIND9 preflight migration, and systemd units"
```

---

### Task 2: Provisioner Job Manager, Admin REST/WS API & `cmd/deka-dns` Wiring

**Files:**
- Create: `internal/provisioner/jobs.go`, `internal/provisioner/jobs_test.go`
- Create: `internal/api/provision_handlers.go`, `internal/api/provision_handlers_test.go`
- Modify: `internal/api/server.go`, `internal/config/config.go`, `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go`

**Interfaces:**
- Consumes: `internal/provisioner.*`, `internal/api.Server`, `internal/auth.*`, `internal/store.Store`
- Produces:
  - `package config`: `ProvisionArtifactsDir string \`yaml:"provision_artifacts_dir"\`` (default `"/var/lib/deka-dns/artifacts"`)
  - `package provisioner`:
    - `type ProvisionJob struct` (`ID`, `Kind` `"preflight"|"provision"`, `Host`, `NodeName`, `NodeRole`, `Arch`, `Status` `"running"|"succeeded"|"failed"`, `CreatedAt`, `UpdatedAt`, `CreatedBy`, `Logs []string`, `Preflight *PreflightReport`, `Result *ProvisionResult`, `Error string` — strictly ZERO credential fields!)
    - `type JobManager struct` with `NewJobManager(cfg EngineConfig, dialer SessionDialer, st *store.Store, mgr *cluster.Manager, peerTimeout time.Duration)`
    - `func (m *JobManager) StartPreflight(ctx context.Context, spec TargetSpec, actor auth.Claims) (ProvisionJob, error)`
    - `func (m *JobManager) StartProvision(ctx context.Context, spec TargetSpec, actor auth.Claims) (ProvisionJob, error)` (generates single-use join token if `spec.JoinToken == ""`, runs `Preflight` + `ProvisionNode`, verifies peer heartbeat if possible, merges imported reverse zones only if requested/returned cleanly without auto-syncing offline peers, zeroes secrets immediately in `defer spec.ClearSecrets()`, records redacted audit log `node.provision`!)
    - `func (m *JobManager) GetJob(id string) (ProvisionJob, bool)`
    - `func (m *JobManager) ListJobs() []ProvisionJob`
    - `func (m *JobManager) SubscribeLogs(id string) ([]string, <-chan string, func(), bool)`
  - `package api`:
    - `func (s *Server) SetProvisioner(jm *provisioner.JobManager)` (`atomic.Pointer[provisioner.JobManager]`, preserving `NewServer(...)`!)
    - `admin`-only routes on `authedMux`:
      - `POST /api/v1/cluster/provision/preflight`
      - `POST /api/v1/cluster/provision/start`
      - `GET /api/v1/cluster/provision/jobs`
      - `GET /api/v1/cluster/provision/jobs/{id}`
      - `GET /api/v1/cluster/provision/jobs/{id}/ws` (`checkWebSocketOrigin(r)`)

- [ ] **Step 1: Write failing tests in `internal/provisioner/jobs_test.go` and `internal/api/provision_handlers_test.go`**

Pin **Review Focus #1 & #2**:
1. `admin` runs `POST /api/v1/cluster/provision/preflight` & `/start` against a mock `SessionDialer`, streams live logs over `GET /api/v1/cluster/provision/jobs/{id}/ws`, and verifies job snapshot/logs/SQLite `audit_logs` contain ZERO password/private key/join token values!
2. `viewer` and `operator` receive `403 Forbidden` on every `/api/v1/cluster/provision/*` HTTP and WS endpoint.
3. Cross-origin `Origin: https://evil.example` WS upgrade receives `403`; nil `SetProvisioner` returns `503 SERVICE_UNAVAILABLE`.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/provisioner/... ./internal/api/...`
Expected: FAIL with missing `JobManager` / routes.

- [ ] **Step 3: Implement `internal/provisioner/jobs.go`, `internal/api/provision_handlers.go`, and wire `server.go`, `config.go`, `cmd/deka-dns/main.go`**

Bound retained in-memory jobs (e.g. max 100 latest jobs) and log lines per job (e.g. max 2000 lines) cleanly so long-lived servers never leak RAM, and wire `Shutdown()` to cancel active background provision contexts cleanly.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/provisioner/... ./internal/api/... ./internal/config/... ./cmd/deka-dns/... && go vet ./...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/provisioner/jobs.go internal/provisioner/jobs_test.go internal/api/provision_handlers.go internal/api/provision_handlers_test.go internal/api/server.go internal/config/config.go cmd/deka-dns/main.go cmd/deka-dns/main_test.go
git commit -m "feat(provisioner,api): add async provision job manager, live log WS, and admin API"
```

---

### Task 3: Local Docker Lab (`ns1`–`ns4` + `ns5-blank` + `mock-komdigi` AXFR/IXFR + Traffic Gen)

**Files:**
- Create: `deploy/docker-lab/mock-komdigi/main.go`, `deploy/docker-lab/mock-komdigi/main_test.go`
- Create: `deploy/docker-lab/Dockerfile.komdigi`, `deploy/docker-lab/Dockerfile.node`, `deploy/docker-lab/Dockerfile.blank`
- Create: `deploy/docker-lab/entrypoint-node.sh`, `deploy/docker-lab/traffic-gen.sh`, `deploy/docker-lab/docker-compose.yml`, `deploy/docker-lab/README.md`

**Interfaces:**
- Consumes: `github.com/miekg/dns`, `bin/deka-dns`, `edge/target/release/deka-edge`, `unbound`
- Produces:
  - `deploy/docker-lab/mock-komdigi`: standalone `miekg/dns` TCP/UDP DNS primary serving `trustpositifkominfo` with full `AXFR` + true delta `IXFR` history across serial bumps, plus HTTP control API (`GET /status`, `POST /bump` adding/removing domains and incrementing SOA serial).
  - `deploy/docker-lab/docker-compose.yml`: isolated bridge network with fixed subnet (`172.28.0.0/24`), services `mock-komdigi`, `ns1` (`rpz_puller`), `ns2` & `ns3` (`rpz_mirror`), `ns4` (`resolver`), and `ns5-blank` (Ubuntu/Debian container running OpenSSH `root` + seeded sample legacy BIND9 reverse-zone fixture at `/etc/bind/` for migration testing), plus `traffic-gen.sh` generating PPPoE allowed (`192.168.88.x`), Komdigi blocked, public PTR (`196.180.103.in-addr.arpa.`), and external non-whitelisted queries expecting `REFUSED`.

- [ ] **Step 1: Write failing tests in `deploy/docker-lab/mock-komdigi/main_test.go`**

Pin **Review Focus #3**:
Test `mock-komdigi` serves `AXFR` initially, increments serial cleanly via `POST /bump` with added/removed domains, and serves incremental `IXFR` deltas cleanly to a `miekg/dns` client (plus falls back to `AXFR` when requested serial is unknown).

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./deploy/docker-lab/mock-komdigi/...`
Expected: FAIL with missing `mock-komdigi`.

- [ ] **Step 3: Implement `mock-komdigi`, Dockerfiles, `docker-compose.yml`, `entrypoint-node.sh`, `traffic-gen.sh`, and `README.md`**

Make scripts POSIX/bash safe (`chmod +x`), ensure `docker compose -f deploy/docker-lab/docker-compose.yml config -q` validates cleanly with zero syntax/schema warnings, and ensure `Dockerfile.node` keeps `deka-edge` + `unbound` + `deka-dns` cleanly separated.

- [ ] **Step 4: Run tests & compose validation to verify GREEN**

Run:
```bash
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -count=1 -race -v ./deploy/docker-lab/mock-komdigi/... && go vet ./deploy/docker-lab/mock-komdigi/...
docker compose -f deploy/docker-lab/docker-compose.yml config -q
```
Expected: PASS with 0 errors.

- [ ] **Step 5: Commit**

```bash
git add deploy/docker-lab/
git commit -m "feat(docker-lab): add mock-komdigi AXFR/IXFR server and 4-node + blank-VPS compose lab"
```

---

### Task 4: Embedded Web UI Scaffold, Proxmox Shell, ID/EN i18n, Typed API Client & Auth Flow

**Files:**
- Modify: `.gitignore` (add `web/node_modules/`)
- Create: `web/package.json`, `web/package-lock.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/postcss.config.js` (or Tailwind Vite plugin), `web/index.html`
- Create: `web/src/index.css`, `web/src/main.tsx`, `web/src/App.tsx`
- Create: `web/src/lib/types.ts`, `web/src/lib/api.ts`, `web/src/lib/i18n.ts`
- Create: `web/src/components/HelpTip.tsx`, `web/src/components/StatusBadge.tsx`, `web/src/components/Shell.tsx`
- Create: `web/src/pages/AuthPage.tsx`

**Interfaces:**
- Consumes: `/api/v1/auth/{status,setup,login,logout,me}`, `/api/v1/cluster/{overview,peers,policies,audit-logs}`
- Produces:
  - Proxmox-style NOC layout with crisp high-density dark/light theme, `Plus Jakarta Sans` / `Inter` + `JetBrains Mono` typography tokens, left tree sidebar (`DATACENTER / CLUSTER` navigation + live `NODES` status/QPS/pending-sync tree), top cluster header (`[ID | EN]` language switcher, theme toggle, active Alerts counter badge, Pending Sync summary pill, active user role badge + logout), and reusable `HelpTip` popover (*"Apa fungsi opsi ini?"* / *"What does this option do?"*).
  - Complete first-boot Setup + Login page (`AuthPage.tsx`) checking `GET /api/v1/auth/status`, plus typed API client (`api.ts`) handling credentials cookie (`credentials: "same-origin"`), JSON error envelopes `{code, error}`, and WebSocket URL builder (`wss://...`).

- [ ] **Step 1: Initialize `web/` toolchain and verify dependencies install cleanly**

Create `web/package.json` (`react`, `react-dom`, `echarts`, `lucide-react`, devDeps `typescript`, `vite`, `@vitejs/plugin-react`, `tailwindcss`, `@tailwindcss/vite`, `@types/react`, `@types/react-dom`), add `web/node_modules/` to `.gitignore`, and run `cd web && npm install`.

- [ ] **Step 2: Implement `web/` scaffold, `types.ts`, `api.ts`, `i18n.ts`, `Shell.tsx`, `HelpTip.tsx`, `StatusBadge.tsx`, `AuthPage.tsx`, and `App.tsx`**

Verify every API field in `web/src/lib/types.ts` against Milestone 1–4 Go structs (`LocalInfo`, `ClusterOverview`, `TelemetrySummary`, `DomainHourlyStat`, `QueryEventRow`, `AlertEvent`, `PolicyDiff`, `DigResult`, `UnboundSnapshot`, `BindImportResult`, `ProvisionJob`). Ensure `web/index.html` has `<title>Deka-DNS</title>`.

- [ ] **Step 3: Run frontend typecheck & Vite build to verify GREEN**

Run: `cd web && npm run typecheck && npm run build`
Expected: PASS cleanly with `web/dist/index.html` generated containing `<title>Deka-DNS</title>`.

- [ ] **Step 4: Commit**

```bash
git add .gitignore web/package.json web/package-lock.json web/tsconfig.json web/vite.config.ts web/index.html web/src/
git commit -m "feat(webui): add Proxmox-style shell, ID/EN i18n, typed API client, and auth flow"
```

---

### Task 5: Web UI — Cluster Overview, Node Detail (`Edge`/`Unbound`/`Dig`/Snapshots) & Accessed Domains Explorer

**Files:**
- Create: `web/src/components/MetricsChart.tsx`, `web/src/components/DigPanel.tsx`, `web/src/components/DomainDrilldown.tsx`
- Create: `web/src/pages/ClusterOverview.tsx`, `web/src/pages/NodeDetail.tsx`, `web/src/pages/AccessedDomains.tsx`
- Modify: `web/src/App.tsx`, `web/src/lib/i18n.ts`, `web/src/lib/api.ts`

**Interfaces:**
- Consumes:
  - `/api/v1/cluster/overview`, `/api/v1/cluster/sync-all-pending`, `/api/v1/cluster/dig`
  - `/api/v1/nodes/{nodeId}/{info,policy-diff,sync-now,metrics,edge/stats,edge/flush-cache,komdigi/status,komdigi/sync,unbound/snapshots,unbound/apply,unbound/rollback/{id},unbound/flush,dig}`
  - `/api/v1/cluster/telemetry/{summary,domains,queries,export,quick-action}` & `/api/v1/nodes/{nodeId}/telemetry/...` & `/api/v1/local/ws/queries` / `/api/v1/nodes/{nodeId}/ws/queries`

- [ ] **Step 1: Implement ECharts time-series chart (`MetricsChart.tsx`), `DigPanel.tsx`, and `DomainDrilldown.tsx`**

Use `ResizeObserver` + clean `chart.dispose()` on unmount; show clear `unreachable` peer cards rather than failing on partial offline nodes.

- [ ] **Step 2: Implement `ClusterOverview.tsx`, `NodeDetail.tsx`, and `AccessedDomains.tsx`**

Ensure:
1. `ClusterOverview`: KPI cards (total QPS, L1+Unbound cache hit, Komdigi blocked, online nodes), cluster node table showing `In Sync` vs `Pending Sync` badges + one-click **Sync Now** / **Sync All Pending** + Policy Diff modal (respecting `operator+` RBAC).
2. `NodeDetail`: tabs for *Overview*, *Edge Cache & RRL*, *Unbound Resolver & 50-Version Snapshots Rollback*, *Komdigi Sync*, *Dig & Trace (4-Node)*, and *Logs/Sync Diff*.
3. `AccessedDomains`: Cluster / per-node selector, range presets (`Realtime`, `15m`, `1h`, `24h`, `7d`, `30d`), Top Accessed/Blocked Domains, Top Clients & PPPoE Subnets, QType/RCODE breakdown, Grouped + Raw tabs, Live filtered WebSocket stream (domain wildcard, CIDR/IP, subnet, qtype, rcode, blocked-only, Pause/Resume + live filter update + clean WS `close()` on unmount), Drilldown drawer + 1-click **Blokir / Whitelist** (`Pending Sync`-safe toast reminder) + 4-Node Dig, and **Export CSV / JSON**.

- [ ] **Step 3: Run `npm run typecheck && npm run build` to verify GREEN**

Run: `cd web && npm run typecheck && npm run build`
Expected: PASS with 0 TypeScript or bundle errors.

- [ ] **Step 4: Commit**

```bash
git add web/src/
git commit -m "feat(webui): implement Cluster Overview, Node Detail, and Accessed Domains Explorer"
```

---

### Task 6: Web UI — Komdigi RPZ & Blocklist, Client Subnets (PPPoE), Reverse DNS (PTR) & Block Page Preview

**Files:**
- Create: `web/src/pages/KomdigiBlocklist.tsx`, `web/src/pages/ClientSubnets.tsx`, `web/src/pages/ReverseDNS.tsx`, `web/src/pages/BlockPageEditor.tsx`
- Modify: `web/src/App.tsx`, `web/src/lib/i18n.ts`, `web/src/lib/api.ts`

**Interfaces:**
- Consumes: `PUT /api/v1/cluster/policies/{key}` (`komdigi_config`, `custom_blocklist`, `whitelist`, `local_overrides`, `subnet_policies`, `reverse_zones`, `blockpage_config`, `rrl`), `POST /api/v1/cluster/rpz/import-preview`, `POST /api/v1/cluster/reverse/import-bind`, `POST /api/v1/cluster/blockpage/preview`

- [ ] **Step 1: Implement all 4 policy & DNS configuration pages (`KomdigiBlocklist.tsx`, `ClientSubnets.tsx`, `ReverseDNS.tsx`, `BlockPageEditor.tsx`)**

Ensure:
1. `KomdigiBlocklist`: Official Komdigi RPZ preset (`trustpositifkominfo`, primaries `139.255.196.202:53` & `182.23.79.202:53`, `direct_pull`/`cluster_mirror`), manual Sync trigger, Custom Blocklist / Whitelist / Local Override editors, Bulk Blocklist import preview modal, and explicit *"Save Policy (Marks Pending Sync)"* workflow.
2. `ClientSubnets`: PPPoE CIDR ACL & action policy editor (`allow_recursion`, `filtering_enabled`, `block_action`, `default_block_ipv4`/`ipv6`, subnet group label, external non-listed IP = `REFUSED` notice + `HelpTip`).
3. `ReverseDNS`: IPv4 CIDR `/24`..`/22` & `ip6.arpa` zone form (`SOA MNAME/RNAME`, `NS` + glue `A`/`AAAA`), Auto-PTR template (`{a}-{b}-{c}-{d}.as149369.deka.net.id.`), Per-IP PTR overrides, and BIND9 Reverse Zone paste/upload importer calling `/api/v1/cluster/reverse/import-bind`.
4. `BlockPageEditor`: Brand/title/Permenkomdigi regulation text/helpdesk WhatsApp+Email+Website/`https_mode` (`disabled`/`fast_close`/`local_tls`)/Custom CSS+HTML editor + sandboxed `<iframe sandbox="" srcDoc={previewHTML}>` live preview!

- [ ] **Step 2: Run `npm run typecheck && npm run build` to verify GREEN**

Run: `cd web && npm run typecheck && npm run build`
Expected: PASS with 0 errors.

- [ ] **Step 3: Commit**

```bash
git add web/src/
git commit -m "feat(webui): implement Komdigi RPZ, PPPoE Subnets, Reverse DNS, and Block Page pages"
```

---

### Task 7: Web UI — Add/Provision Node (Token + SSH Live Stream), Users/Audit Log & Alert Center

**Files:**
- Create: `web/src/pages/ProvisionNode.tsx`, `web/src/pages/UsersAudit.tsx`, `web/src/pages/AlertsWebhooks.tsx`
- Modify: `web/src/App.tsx`, `web/src/lib/i18n.ts`, `web/src/lib/api.ts`

**Interfaces:**
- Consumes: `/api/v1/cluster/join-tokens*`, `/api/v1/cluster/provision/{preflight,start,jobs,jobs/{id},jobs/{id}/ws}`, `/api/v1/cluster/users*`, `/api/v1/cluster/audit-logs`, `/api/v1/cluster/alerts*`, `PUT /api/v1/cluster/policies/{alert_rules,webhooks}`

- [ ] **Step 1: Implement `ProvisionNode.tsx`, `UsersAudit.tsx`, and `AlertsWebhooks.tsx`**

Ensure:
1. `ProvisionNode`: Two clean tabs — **Join via Token (`deka_join_...`)** (Admin generates token, gets copyable `deka-dns join` CLI snippet) & **Zero-Touch SSH Provisioner** (explicit RAM-only credential notice, Preflight check showing BIND9 detection / port `:80`/`:443` status / arch, **Start Provision**, live monospace WebSocket log terminal auto-scrolling cleanly and closing on unmount, plus Job History list).
2. `UsersAudit`: Admin RBAC user management (`admin`, `operator`, `viewer`, enable/disable, password reset, delete with last-admin safeguard feedback) + searchable cluster Audit Log viewer.
3. `AlertsWebhooks`: Alert Rules threshold & cooldown form (`peer_offline`, `edge_down`, `unbound_down`, `komdigi_sync_failed`, `komdigi_stale`, `servfail_spike`, `rrl_drop_spike`, `disk_high`), active/resolved Alert Events table with 1-click **Acknowledge**, and Webhook Targets CRUD (`generic_json`, `discord`, `telegram` chat_id, `slack`) + 1-click **Test Webhook**.

- [ ] **Step 2: Run `npm run typecheck && npm run build` to verify GREEN**

Run: `cd web && npm run typecheck && npm run build`
Expected: PASS with 0 errors.

- [ ] **Step 3: Commit**

```bash
git add web/src/
git commit -m "feat(webui): implement SSH Provisioner terminal, Users/Audit, and Alert Center"
```

---

### Task 8: Production `web/dist` Embedding, Cross-Stack Quality Gates & `docs/SESSION_HANDOFF.md`

**Files:**
- Commit updated `web/dist/` assets built from `web/src/`
- Modify: `docs/SESSION_HANDOFF.md`
- Verify: `internal/api/api_test.go` (`TestBootstrapIsolationPolicyVersionAndSPA` against embedded production `web/dist/`)

- [ ] **Step 1: Build production `web/dist/` and verify `//go:embed all:dist` integration**

Run:
```bash
cd web && npm run typecheck && npm run build
```
Verify `web/dist/index.html` and `web/dist/assets/*` exist, `<title>Deka-DNS</title>` is intact, and zero source-map secrets or unreferenced files exist.

- [ ] **Step 2: Update `docs/SESSION_HANDOFF.md` reflecting completed Milestones 1–5**

Document all implemented binaries, architecture summary, Docker Lab quick-start commands (`deploy/docker-lab/`), systemd unit locations (`deploy/systemd/`), and verified toolchain commands cleanly.

- [ ] **Step 3: Run ALL Cross-Stack Quality Gates**

```bash
cd /home/dhedhy/Project/Deka-DNS
cd web && npm run typecheck && npm run build && cd ..
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -count=1 -race -v ./...
go vet ./...
CGO_ENABLED=0 go build -o bin/deka-dns ./cmd/deka-dns
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/deka-dns-linux-arm64 ./cmd/deka-dns
./bin/deka-dns version
export RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo PATH="/home/dhedhy/.cargo/bin:$PATH"
(cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test)
docker compose -f deploy/docker-lab/docker-compose.yml config -q
```
Expected: Every single test, linter, cross-compile build, SPA embed check, and compose validation exits 0 cleanly!

- [ ] **Step 4: Commit**

```bash
git add web/dist/ docs/SESSION_HANDOFF.md
git commit -m "chore(release): embed production Web UI dist and finalize session handoff"
```
