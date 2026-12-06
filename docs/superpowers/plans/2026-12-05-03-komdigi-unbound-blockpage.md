# Deka-DNS Milestone 3: Komdigi RPZ Sync, Snapshot Compiler, Unbound Manager, Block Page & Imperative Sync Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect the Go control plane (`deka-dns`) to the Rust data plane (`deka-edge`) and local Unbound backend (`127.0.0.1:5353`) by implementing the 68-byte `DEKASNAP` v1 binary snapshot compiler, Unix socket IPC client, Komdigi RPZ (`trustpositifkominfo`) native `AXFR`/`IXFR` sync + mTLS cluster mirror, bulk blocklist & BIND9 reverse-zone importers, Unbound config generator with 50-version rollback, Built-in Walled Garden Block Page (`:80`/`:443`), 4-node `dig` diagnostics, and strictly imperative `Pending Sync` / **Sync Now** orchestration.

**Architecture:** Policy metadata (`rrl`, `reverse_zones`, `subnet_policies`, `local_overrides`, `whitelist`, `custom_blocklist`, `komdigi_config`, `blockpage_config`, `unbound_config`) continues to replicate across peers via Milestone 1's Lamport/LWW `cluster_policies` table without auto-applying. Large Komdigi RPZ domain sets (up to 3M+ domains) are stored outside SQLite in compressed atomic files (`<DataDir>/rpz/trustpositifkominfo.list.zst`, keeping SQLite well under the 2 GB guard) and distributed from `rpz_puller` to `rpz_mirror` peers over mTLS. On explicit **Sync Now** or imperative push to online nodes, `deka-dns` compiles a SHA-256-verified `zstd`-compressed `DEKASNAP` v1 snapshot (`<DataDir>/snapshots/active-edge.bin`) and signals `deka-edge` via `/run/deka-dns/edge.sock` (`RELOAD_SNAPSHOT`) for `< 1 ms` zero-drop `arc-swap`.

**Tech Stack:** Go `1.26+` (`CGO_ENABLED=0`), `github.com/miekg/dns`, `github.com/klauspost/compress/zstd`, `modernc.org/sqlite`, stdlib `html/template`, `net`, `crypto/tls`, `os/exec`; interoperating with Milestone 2 Rust `deka-edge` (`edge/src/snapshot.rs` & `edge/src/ipc.rs`).

**Spec:** [docs/superpowers/specs/2026-12-05-deka-dns-design.md](../specs/2026-12-05-deka-dns-design.md)

### Milestone Roadmap (5 Independent Plans)
1. **Plan 1 (Complete):** Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)
2. **Plan 2 (Complete):** Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)
3. **Plan 3 (this document):** Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)
4. **Plan 4:** ISP-Scale Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)
5. **Plan 5:** Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)

## Global Constraints

- **Workspace & Toolchain:** Project root `/home/dhedhy/Project/Deka-DNS`; Go `1.26.5` (`/home/dhedhy/Apps/go-sdk/go/bin/go`, `CGO_ENABLED=0`); Rust `1.99.1` (`RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo`, `/home/dhedhy/.cargo/bin`). Every Go task must pass `go test -race ./...`, `go vet ./...`, and `CGO_ENABLED=0 go build ./cmd/deka-dns`.
- **Exact `DEKASNAP` v1 Wire Contract (`edge/src/snapshot.rs`):** Fixed **68-byte** big-endian header (`magic[8] "DEKASNAP"`, `format_version u16=1`, `flags u16` with `FLAG_ZSTD=0x0001`, `snapshot_version u64`, `komdigi_serial u32`, `created_at u64`, `payload_len u32`, `payload_sha256[32]` over the exact `payload_len` bytes following the header). `BlockAction` JSON matches Rust `#[serde(rename_all = "snake_case")]` (`"block_page_redirect"`, `"nx_domain"`, `"no_data"`, or `{"cname":"target."}`).
- **Komdigi Official RPZ Defaults (Ver. 260326):** Zone `trustpositifkominfo`, default primary servers `139.255.196.202:53` and `182.23.79.202:53` (never `103.154.123.130`), default poll interval `5m`, supporting both `direct_pull` and `cluster_mirror` modes.
- **SQLite Size Safety:** Never store millions of Komdigi RPZ domain rows in SQLite; persist normalized RPZ lists as atomic zstd files under `<DataDir>/rpz/` and store only sync metadata in SQLite.
- **Strictly Imperative Policy Sync (`Pending Sync`):** Offline nodes reconnecting via gossip NEVER silently apply policies or reload `deka-edge`/`unbound`; `applied_policy_version` only advances after an explicit **Sync Now** or imperative push succeeds.
- **No BIND9 Runtime Scope Drift:** Legacy BIND9 support is strictly limited to read-only parsing/import of existing Reverse DNS zone files (`internal/reverse/bind_import.go`).
- **Strict Commit Attribution:** Every git commit MUST use only the repository owner's configured git identity; NEVER include any AI agent or other person as Author, Committer, or `Co-Authored-By` trailer.

## Review Focus

1. **Go↔Rust `DEKASNAP` v1 cross-language compatibility (68-byte header + `FLAG_ZSTD` + `BlockAction` JSON):** Snapshots compiled by Go (`internal/edge`) MUST load cleanly into Rust `deka-edge` (`RELOAD_SNAPSHOT` over `/run/deka-dns/edge.sock`) with matching version, serial, `BlockAction::Cname`, and RPZ domain count. *(Pinned in Task 1 & Task 2)*
2. **Built-in Block Page XSS & `:80`/`:443` port conflict resilience:** Malicious `Host: <script>alert(1)</script>.test` headers MUST be HTML-escaped via `html/template`, and an already-occupied port `:80`/`:443` must fail preflight cleanly without crashing `deka-dns` `:8443`. *(Pinned in Task 6)*
3. **Unbound staging validation & auto-rollback on failed health check:** Invalid Unbound configs rejected by `unbound-checkconf` MUST never touch the active config file; if `unbound-control reload` succeeds but the live DNS probe to `127.0.0.1:5353` fails, `Manager.Apply` MUST automatically restore the previous working snapshot. *(Pinned in Task 5)*
4. **Komdigi `IXFR` delta accuracy, `AXFR` fallback & atomic RPZ file replacement:** Incremental `IXFR` add/delete deltas must preserve unaffected domains; an `IXFR` request answered with a full `AXFR` must be parsed cleanly; mid-transfer failures must leave the previous `<DataDir>/rpz/trustpositifkominfo.list.zst` untouched. *(Pinned in Task 3)*
5. **Strictly imperative `Pending Sync` / `Sync Now` across offline recovery:** Updating a cluster policy while a peer is offline MUST keep that peer in `pending_sync` even after it reconnects and receives gossip; its `applied_policy_version` and `active-edge.bin` MUST advance ONLY when `POST /api/v1/nodes/{nodeId}/sync-now` or `POST /api/v1/cluster/sync-all-pending` is called. *(Pinned in Task 7 & Task 8)*

---

## File Map

- Modify: `go.mod`, `go.sum` — Add `github.com/miekg/dns` and `github.com/klauspost/compress`.
- Create: `internal/store/migrations/002_dns_policy_state.sql` — Add `komdigi_sync_state` and `unbound_snapshots` tables.
- Modify: `internal/store/models.go`, `internal/store/db.go`, `internal/store/db_test.go` — Repositories for `KomdigiSyncState` and `UnboundSnapshot` (with 50-version retention pruning).
- Create: `internal/edge/snapshot.go`, `internal/edge/snapshot_test.go` — `DEKASNAP` v1 68-byte binary snapshot compiler (`WriteSnapshot`, `VerifySnapshot`, Rust-compatible `SnapshotMeta` & `BlockAction`).
- Create: `internal/edge/ipc_client.go`, `internal/edge/ipc_client_test.go` — Unix socket NDJSON IPC client (`Ping`, `Stats`, `ReloadSnapshot`, `FlushCache`, `DrainTelemetry`) + cross-language Go→Rust test.
- Create: `internal/rpz/komdigi.go`, `internal/rpz/importer.go`, `internal/rpz/rpz_test.go` — Komdigi `AXFR`/`IXFR` poller, RPZ trigger normalizer, atomic `.list.zst` storage, and bulk blocklist importer (plain/hosts/RPZ).
- Create: `internal/reverse/cidr.go`, `internal/reverse/bind_import.go`, `internal/reverse/reverse_test.go` — CIDR `/24` & IPv6 `ip6.arpa.` zone builder, Auto-PTR template validator, and BIND9 reverse zone parser.
- Create: `internal/unbound/config.go`, `internal/unbound/manager.go`, `internal/unbound/unbound_test.go` — Auto-tuned ~35-line Unbound config generator, `unbound-checkconf` staging, 50-version rollback, `unbound-control` wrapper, and post-reload DNS health check.
- Create: `internal/blockpage/server.go`, `internal/blockpage/server_test.go` — Built-in Walled Garden `:80` HTTP + optional `:443` (`fast_close` / `local_tls`) server, XSS-safe template rendering, live preview, and port conflict preflight.
- Create: `internal/syncer/syncer.go`, `internal/syncer/syncer_test.go` — Snapshot compiler + `deka-edge` reload coordinator, `Pending Sync` diff & `Sync Now` / `Sync All Pending` fan-out, and `rpz_puller` → `rpz_mirror` mTLS bundle distribution.
- Create: `internal/diag/dig.go`, `internal/diag/dig_test.go` — Structured `dig` query runner for single-node and 4-node cluster diagnostics.
- Modify: `internal/config/config.go`, `internal/api/server.go`, `internal/api/cluster_handlers.go`, `cmd/deka-dns/main.go`, plus Create: `internal/api/dns_handlers.go`, `internal/api/dns_handlers_test.go` — Wire all Milestone 3 config fields, REST endpoints, and node startup services.

---

### Task 1: Dependencies, SQLite Migration `002` & Go `DEKASNAP` v1 Snapshot Compiler

**Files:**
- Modify: `go.mod`, `go.sum`
- Create: `internal/store/migrations/002_dns_policy_state.sql`
- Modify: `internal/store/models.go`, `internal/store/db.go`, `internal/store/db_test.go`
- Create: `internal/edge/snapshot.go`
- Test: `internal/edge/snapshot_test.go`

**Interfaces:**
- Consumes: `github.com/klauspost/compress/zstd`, `internal/store.Store`
- Produces:
  - Migration `002_dns_policy_state.sql`:
    - `komdigi_sync_state (zone TEXT PRIMARY KEY, soa_serial INTEGER NOT NULL DEFAULT 0, domain_count INTEGER NOT NULL DEFAULT 0, last_sync_at INTEGER NOT NULL DEFAULT 0, last_sync_mode TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '', bundle_sha256 TEXT NOT NULL DEFAULT '')`
    - `unbound_snapshots (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, created_by TEXT NOT NULL, config_text TEXT NOT NULL, note TEXT NOT NULL DEFAULT '')`
  - `package store`:
    - `type KomdigiSyncState struct` + `UpsertKomdigiSyncState`, `GetKomdigiSyncState(ctx, zone)`
    - `type UnboundSnapshot struct` + `InsertUnboundSnapshot(ctx, snap, maxKeep int)` (prunes oldest beyond `maxKeep`, default 50), `ListUnboundSnapshots(ctx, limit)`, `GetUnboundSnapshot(ctx, id)`
  - `package edge`:
    - Constants: `SnapshotMagic = "DEKASNAP"`, `SnapshotFormatVersion uint16 = 1`, `FlagZstd uint16 = 0x0001`, `HeaderLen = 68`
    - Structs matching `edge/src/snapshot.rs` field-for-field: `BlockAction` (custom `MarshalJSON`/`UnmarshalJSON` producing `"block_page_redirect"`, `"nx_domain"`, `"no_data"`, or `{"cname":"..."}`), `RrlConfig`, `SoaSpec`, `GlueSpec`, `ReverseZoneSpec`, `SubnetPolicySpec`, `LocalOverrideSpec`, `CustomBlockRuleSpec`, `SnapshotMeta`, `SnapshotHeader`
    - `func EncodeSnapshot(w io.Writer, snapshotVersion uint64, komdigiSerial uint32, createdAt int64, meta SnapshotMeta, rpzDomains []string, compressZstd bool) (SnapshotHeader, error)`
    - `func WriteSnapshotFile(path string, snapshotVersion uint64, komdigiSerial uint32, createdAt int64, meta SnapshotMeta, rpzDomains []string, compressZstd bool) (SnapshotHeader, error)` (atomic write-temp + `0644` + `os.Rename`)
    - `func ReadSnapshotHeader(r io.Reader) (SnapshotHeader, error)`

- [ ] **Step 1: Add Go dependencies (`miekg/dns`, `klauspost/compress`) and write migration `002_dns_policy_state.sql`**

Run:
```bash
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go get github.com/miekg/dns github.com/klauspost/compress
```
Create `internal/store/migrations/002_dns_policy_state.sql` with `komdigi_sync_state` and `unbound_snapshots` tables plus index `idx_unbound_snapshots_created_at ON unbound_snapshots(created_at DESC)`.

- [ ] **Step 2: Write failing tests in `internal/store/db_test.go` and `internal/edge/snapshot_test.go`**

Pin **Review Focus #1**: verify 68-byte header layout (`DEKASNAP`, version `1`, `FlagZstd`, big-endian offsets, SHA-256 over on-disk payload bytes), `BlockAction` JSON serialization (`"block_page_redirect"`, `"nx_domain"`, `"no_data"`, `{"cname":"walled.deka.net.id."}`), `WriteSnapshotFile` atomic replacement, and `InsertUnboundSnapshot` 50-version retention pruning.

- [ ] **Step 3: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/store/... ./internal/edge/...`
Expected: FAIL with undefined symbols.

- [ ] **Step 4: Implement store repositories and `internal/edge/snapshot.go`**

- Ensure non-nil empty slices in `SnapshotMeta` serialize as `[]` (never `null`, because Rust `Vec<T>` rejects JSON `null`!).
- Ensure `ReverseZoneSpec.Overrides` serializes as `{}` when empty (never `null`, because Rust `HashMap<String, String>` rejects JSON `null`!).
- Compute `payload_sha256` over the exact compressed (if `FlagZstd`) or uncompressed payload bytes written after the 68-byte header.

- [ ] **Step 5: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/store/... ./internal/edge/... && go vet ./...`
Expected: PASS with 0 warnings.

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum internal/store/ internal/edge/
git commit -m "feat(edge,store): add DEKASNAP v1 snapshot compiler and Milestone 3 SQLite migration"
```

---

### Task 2: Rust Edge Unix Socket IPC Client (`internal/edge/ipc_client.go`) & Go↔Rust Interop Test

**Files:**
- Create: `internal/edge/ipc_client.go`
- Test: `internal/edge/ipc_client_test.go`

**Interfaces:**
- Consumes: `edge/src/ipc.rs` NDJSON protocol over Unix socket (`/run/deka-dns/edge.sock`), `internal/edge.WriteSnapshotFile`
- Produces:
  - `package edge`:
    - `type Client struct` with `NewClient(socketPath string, timeout time.Duration) *Client`
    - `type PingResponse struct { Version string; SnapshotVersion uint64; KomdigiSerial uint32; UptimeSecs uint64 }`
    - `type EdgeCounters struct { TotalQueries, CacheHits, CacheMisses, BlockedKomdigi, BlockedCustom, RefusedCount, ServfailCount, RrlDrops, RrlSlips, ReverseAuthHits, DroppedEvents uint64 }`
    - `type StatsResponse struct { SnapshotVersion uint64; KomdigiSerial uint32; RPZDomainCount, CacheEntries int; Counters EdgeCounters }`
    - `type ReloadResponse struct { SnapshotVersion uint64; KomdigiSerial uint32; RPZDomainCount int; ReloadMs uint64 }`
    - `type QueryEvent struct { Ts int64; ClientIP, SubnetGroup, Domain, QType, Rcode, Action, RuleSource string; LatencyUs uint64; CacheHit bool }`
    - `type DrainTelemetryResponse struct { DroppedEvents uint64; Events []QueryEvent }`
    - Methods: `Ping(ctx)`, `Stats(ctx)`, `ReloadSnapshot(ctx, path string)`, `FlushCache(ctx)`, `DrainTelemetry(ctx, max int)`

- [ ] **Step 1: Write failing tests in `internal/edge/ipc_client_test.go`**

Include:
1. Unit tests against an in-process mock Unix domain socket verifying all 5 commands (`PING`, `STATS`, `RELOAD_SNAPSHOT`, `FLUSH_CACHE`, `DRAIN_TELEMETRY`), error propagation (`{"ok":false,"error":"..."}`), and context timeout.
2. **Real Go↔Rust interoperability test (`TestGoSnapshotLoadsIntoRealDekaEdge` — pins Review Focus #1):** If `edge/target/release/deka-edge` (or `edge/target/debug/deka-edge`) exists, spawn `deka-edge` on ephemeral `127.0.0.1:0` UDP/TCP + temp Unix socket, write a `FLAG_ZSTD` `DEKASNAP` v1 snapshot via Go `WriteSnapshotFile` (including a `BlockAction` `Cname`, `BlockPageRedirect`, `ReverseZoneSpec`, and `judi.test` RPZ domain), call `client.ReloadSnapshot(ctx, snapPath)`, verify `ReloadResponse` (`SnapshotVersion`, `KomdigiSerial`, `RPZDomainCount`), and confirm `Stats` matches!

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/edge/...`
Expected: FAIL with undefined `NewClient`.

- [ ] **Step 3: Implement `internal/edge/ipc_client.go`**

Connect per call via `net.Dialer{Timeout: c.timeout}.DialContext(ctx, "unix", c.socketPath)`, apply deadline from `ctx`/timeout, write compact single-line JSON + `\n`, read single-line JSON response with bounded reader (`16 MiB` max for large `DRAIN_TELEMETRY`), check `ok == true`, and return structured errors on `ok == false`.

- [ ] **Step 4: Run tests to verify GREEN (including real `deka-edge` interop)**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/edge/... && go vet ./internal/edge/...`
Expected: PASS (with `TestGoSnapshotLoadsIntoRealDekaEdge` passing against `edge/target/release/deka-edge`).

- [ ] **Step 5: Commit**

```bash
git add internal/edge/ipc_client.go internal/edge/ipc_client_test.go
git commit -m "feat(edge): add Unix socket NDJSON IPC client and Go-to-Rust snapshot interop test"
```

---

### Task 3: Komdigi RPZ Native Sync Engine (`AXFR`/`IXFR`) & Bulk Blocklist Importer

**Files:**
- Create: `internal/rpz/komdigi.go`
- Create: `internal/rpz/importer.go`
- Test: `internal/rpz/rpz_test.go`

**Interfaces:**
- Consumes: `github.com/miekg/dns`, `github.com/klauspost/compress/zstd`, `internal/store.Store`
- Produces:
  - `package rpz`:
    - Constants: `DefaultKomdigiZone = "trustpositifkominfo"`, `DefaultServer1 = "139.255.196.202:53"`, `DefaultServer2 = "182.23.79.202:53"`, `DefaultPollInterval = 5 * time.Minute`
    - `type SyncMode string` (`ModeDirectPull = "direct_pull"`, `ModeClusterMirror = "cluster_mirror"`)
    - `type KomdigiConfig struct { Enabled bool; Zone string; PrimaryServers []string; PollIntervalSeconds int; Mode SyncMode }`
    - `func DefaultKomdigiConfig() KomdigiConfig`
    - `func NormalizeRPZTrigger(ownerName, zoneName string) (string, bool)` (strips `.<zone>.`, strips leading `*.`, lowercases, rejects RPZ special triggers like `rpz-ip`/`rpz-nsdname` cleanly)
    - `type SyncResult struct { Serial uint32; DomainCount int; TransferMode string; BundleSHA256 string; Changed bool }`
    - `type KomdigiSyncer struct` with `NewKomdigiSyncer(dataDir, selfNodeID string, st *store.Store) *KomdigiSyncer`
    - `func (k *KomdigiSyncer) SyncOnce(ctx context.Context, cfg KomdigiConfig) (SyncResult, error)` (queries `SOA` across `PrimaryServers` with failover; skips transfer if serial unchanged and bundle exists; requests `IXFR=<last_serial>` when `last_serial > 0` and falls back cleanly if server responds with full `AXFR`; merges IXFR delete/add deltas against existing domain set; writes sorted deduplicated `<DataDir>/rpz/<zone>.list.zst` atomically via temp file + rename; updates `komdigi_sync_state`)
    - `func (k *KomdigiSyncer) BundlePath(zone string) string`
    - `func (k *KomdigiSyncer) LoadDomains(zone string) ([]string, uint32, error)`
    - `func (k *KomdigiSyncer) ApplyMirroredBundle(ctx context.Context, zone string, serial uint32, expectedSHA256, sourceNodeID string, r io.Reader) (SyncResult, error)` (verifies SHA-256 + valid zstd domain list before atomic rename!)
    - `type ImportPreview struct { Format string; ValidDomains []string; InvalidCount, DuplicateCount int }`
    - `func ParseBulkBlocklist(r io.Reader, zoneHint string) (ImportPreview, error)` (auto-detects plain domain list, `/etc/hosts` `0.0.0.0`/`127.0.0.1` lines, and BIND RPZ lines; deduplicates & normalizes)

- [ ] **Step 1: Write failing tests in `internal/rpz/rpz_test.go`**

Pin **Review Focus #4**:
1. Spin up an in-process mock `miekg/dns` TCP/UDP server serving `trustpositifkominfo.`:
   - Serial 100 (`AXFR` with `judi1.test.`, `*.judi2.test.`, `bad3.test.`) → `SyncOnce` pulls `AXFR`, saves `.list.zst`, records `DomainCount == 3`, `Serial == 100`.
   - Second `SyncOnce` at Serial 100 → `Changed == false`, zero transfer.
   - Bump mock server to Serial 101 serving true incremental `IXFR` (deletes `bad3.test.`, adds `judi4.test.`) → `SyncOnce` applies delta, final domains are `["judi1.test", "judi2.test", "judi4.test"]`, `TransferMode == "ixfr"`.
   - Bump mock server to Serial 102 returning full `AXFR` in response to `IXFR` → `SyncOnce` handles fallback cleanly.
   - Simulate failed mid-transfer at Serial 103 → returns error while previous `.list.zst` (Serial 102) remains intact!
2. Test `ApplyMirroredBundle` rejecting SHA-256 mismatch and accepting valid mirrored `.list.zst`.
3. Test `ParseBulkBlocklist` across plain domains, `/etc/hosts`, BIND RPZ, comments, duplicates, and invalid lines.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/rpz/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/rpz/komdigi.go` and `internal/rpz/importer.go`**

Follow RFC 1995 `IXFR` state machine carefully: an `IXFR` response starting with `[SOA(new), SOA(old), ...deletes..., SOA(new), ...adds..., SOA(new)]` is incremental, whereas `[SOA(new), ...all records..., SOA(new)]` (second RR is NOT `SOA(old)`) is a full `AXFR` fallback! Always write `.list.zst` to a temp file in `<DataDir>/rpz/`, sync/close, and `os.Rename` atomically.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/rpz/... && go vet ./internal/rpz/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/rpz/
git commit -m "feat(rpz): add Komdigi AXFR/IXFR sync engine, cluster mirror storage, and bulk importer"
```

---

### Task 4: Public Authoritative Reverse DNS Helper & BIND9 Reverse Zone Importer

**Files:**
- Create: `internal/reverse/cidr.go`
- Create: `internal/reverse/bind_import.go`
- Test: `internal/reverse/reverse_test.go`

**Interfaces:**
- Consumes: `github.com/miekg/dns`, `internal/edge.{ReverseZoneSpec, SoaSpec, GlueSpec}`
- Produces:
  - `package reverse`:
    - `type ReverseBlockInput struct { CIDR string; TTL uint32; SOA edge.SoaSpec; NSRecords []string; Glue []edge.GlueSpec; AutoPTRTemplate string; Overrides map[string]string }`
    - `func BuildReverseZonesFromCIDR(in ReverseBlockInput) ([]edge.ReverseZoneSpec, error)` (splits IPv4 `/24`, `/23`, `/22`..`/16` into standard `/24` `c.b.a.in-addr.arpa.` zones, supports IPv6 nibble-aligned `/32`..`/64` `ip6.arpa.` zones, validates Auto-PTR template tokens `{a}`, `{b}`, `{c}`, `{d}`, `{ip-dash}`, `{nibble}`, validates override IPs & FQDNs, partitions overrides into their matching `/24` zone)
    - `func ValidateAutoPTRTemplate(tmpl string, ipv6 bool) error`
    - `type BindImportResult struct { Zone edge.ReverseZoneSpec; ImportedPTRCount int; DetectedTemplate string; OverrideCount int }`
    - `func ParseBindReverseZone(r io.Reader, originHint string) (BindImportResult, error)` (parses `$TTL`, `$ORIGIN`, `SOA`, `NS`, `A`, `AAAA`, `PTR` via `dns.NewZoneParser`; detects majority `{a}-{b}-{c}-{d}.<suffix>.` pattern if `>= 50%` of PTRs match a consistent ISP suffix, turning exceptions into `Overrides`!)

- [ ] **Step 1: Write failing tests in `internal/reverse/reverse_test.go`**

Pin the product owner's real ISP reverse zone (`103.180.196.0/24` → `196.180.103.in-addr.arpa.`, `ns.deka.net.id.`, `103-180-196-X.as149369.deka.net.id.`):
1. `BuildReverseZonesFromCIDR` splitting `103.180.196.0/23` into `196.180.103.in-addr.arpa.` and `197.180.103.in-addr.arpa.`, routing per-IP overrides into the right `/24`, and generating IPv6 `ip6.arpa.` for `2400:1234:ab00::/48`.
2. `ParseBindReverseZone` parsing a realistic BIND9 zone file containing `$TTL 3600`, `$ORIGIN 196.180.103.in-addr.arpa.`, `SOA`, `NS`, glue `A`, 10 `PTR` records matching `103-180-196-X.as149369.deka.net.id.` plus 1 custom override `10 IN PTR mail.klien.co.id.` → auto-detects `DetectedTemplate == "{a}-{b}-{c}-{d}.as149369.deka.net.id."` and `Overrides["103.180.196.10"] == "mail.klien.co.id."`!
3. Validation errors for invalid CIDR, bad Auto-PTR template, non-reverse BIND9 forward zone rejected cleanly.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/reverse/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/reverse/cidr.go` and `internal/reverse/bind_import.go`**

Ensure `ParseBindReverseZone` rejects non-reverse forward zones (`!strings.HasSuffix(origin, ".in-addr.arpa.") && !strings.HasSuffix(origin, ".ip6.arpa.")`) to uphold the No-Silent-Scope-Drift invariant.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/reverse/... && go vet ./internal/reverse/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/reverse/
git commit -m "feat(reverse): add CIDR reverse zone builder and legacy BIND9 reverse zone importer"
```

---

### Task 5: Unbound Recursive Backend Manager, Config Generator & 50-Version Auto-Rollback

**Files:**
- Create: `internal/unbound/config.go`
- Create: `internal/unbound/manager.go`
- Test: `internal/unbound/unbound_test.go`

**Interfaces:**
- Consumes: `github.com/miekg/dns`, `internal/store.Store`
- Produces:
  - `package unbound`:
    - `type Config struct { ListenAddr string; ControlAddr string; NumThreads int; MsgCacheSizeMB int; RRSetCacheSizeMB int; OutgoingRange int; SoReuseport bool; Prefetch bool; PrefetchKey bool; QnameMinimisation bool; ServeExpired bool; ServeExpiredTTL int; RootHintsPath string; AutoTrustAnchorPath string }`
    - `func AutoTuneConfig(numCPU int, totalRAMMB int) Config` (strictly defaults `ListenAddr: "127.0.0.1@5353"`, `ControlAddr: "127.0.0.1@8953"`, `ServeExpiredTTL: 86400`)
    - `func RenderConfig(cfg Config) (string, error)` (renders clean ~35-line `/etc/unbound/unbound.conf.d/deka-dns.conf` enforcing `access-control: 127.0.0.0/8 allow`, `access-control: 0.0.0.0/0 refuse`, `harden-glue: yes`, `harden-dnssec-stripped: yes`, and strictly loopback `remote-control`)
    - `type CommandRunner interface { Run(ctx context.Context, name string, args ...string) ([]byte, error) }`
    - `type DNSProber func(ctx context.Context, addr string) error`
    - `type Manager struct` with `NewManager(confPath, controlAddr, listenHostPort string, st *store.Store, runner CommandRunner, prober DNSProber) *Manager`
    - `func (m *Manager) Apply(ctx context.Context, cfg Config, actor, note string) (store.UnboundSnapshot, error)` (render -> write staging temp file -> `unbound-checkconf <staging>` -> save snapshot to SQLite keeping max 50 -> atomic rename to `confPath` -> `unbound-control reload` -> `prober(ctx, listenHostPort)` -> **auto-rollback to previous file + reload if probe fails!**)
    - `func (m *Manager) Rollback(ctx context.Context, snapshotID, actor string) (store.UnboundSnapshot, error)`
    - `func (m *Manager) FlushZone(ctx context.Context, zone string) error`
    - `func (m *Manager) FlushAll(ctx context.Context) error`
    - `func (m *Manager) Stats(ctx context.Context) (map[string]string, error)` (parses `unbound-control stats_noreset` `key=value` lines)

- [ ] **Step 1: Write failing tests in `internal/unbound/unbound_test.go`**

Pin **Review Focus #3**:
1. `RenderConfig` enforces loopback-only `127.0.0.1@5353`, `access-control: 0.0.0.0/0 refuse`, `harden-glue: yes`, `harden-dnssec-stripped: yes`, and rejects non-loopback `ListenAddr` / `ControlAddr`.
2. `Manager.Apply` with failing `unbound-checkconf` returns error and NEVER modifies the existing active config file.
3. `Manager.Apply` with passing `unbound-checkconf` and `unbound-control reload` but FAILING `DNSProber` automatically restores the previous active config file and calls `unbound-control reload` again!
4. `Manager.Rollback(ctx, snapID, "admin")` restores a previous snapshot cleanly, and `Stats` parses `total.num.queries=1234` cleanly.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/unbound/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/unbound/config.go` and `internal/unbound/manager.go`**

Default `DNSProber` sends a real UDP DNS query (`. NS` or `localhost. A` with RD=1) via `miekg/dns` to `127.0.0.1:5353` with a 2s timeout, verifying a non-error response is received. Serialize `Apply`/`Rollback` with a `sync.Mutex`.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/unbound/... && go vet ./internal/unbound/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/unbound/
git commit -m "feat(unbound): add config generator, staged checkconf validation, and auto-rollback manager"
```

---

### Task 6: Built-In Block Page Server (Walled Garden `:80` & Optional `:443`)

**Files:**
- Create: `internal/blockpage/server.go`
- Test: `internal/blockpage/server_test.go`

**Interfaces:**
- Consumes: stdlib `html/template`, `net/http`, `crypto/tls`, `crypto/ecdsa`
- Produces:
  - `package blockpage`:
    - `type HTTPSMode string` (`HTTPSDisabled = "disabled"`, `HTTPSFastClose = "fast_close"`, `HTTPSLocalTLS = "local_tls"`)
    - `type Config struct { Enabled bool; BrandName, LogoURL, Title, RegulationText, Message, HelpdeskWhatsApp, HelpdeskEmail, HelpdeskWebsite, CustomCSS, CustomHTML string; HTTPSMode HTTPSMode }`
    - `func DefaultConfig() Config` (defaults to `Deka Net / Deka-DNS`, *Permenkomdigi No. 5 Tahun 2020*, clean responsive built-in HTML/CSS)
    - `func CheckPortAvailable(addr string) error` (preflight probe via `net.Listen("tcp", addr)` + immediate close)
    - `type Server struct` with `NewServer(cfg Config) (*Server, error)`
    - `func (s *Server) UpdateConfig(cfg Config) error` (atomic swap of compiled `html/template` + config)
    - `func (s *Server) RenderPreview(cfg Config, sampleDomain, sampleClientIP string) (string, error)` (for dashboard live preview)
    - `func (s *Server) Handler() http.Handler` (renders XSS-escaped block page extracting `r.Host` without port and `clientIP`, returns HTTP `200 OK` with `Content-Type: text/html; charset=utf-8` and `Cache-Control: no-store`)
    - `func (s *Server) Start(ctx context.Context, httpAddr, httpsAddr string) error` (binds `:80` HTTP and optional `:443` listener supporting `fast_close` immediate close vs `local_tls` self-signed cert; graceful shutdown on `ctx.Done()`)

- [ ] **Step 1: Write failing tests in `internal/blockpage/server_test.go`**

Pin **Review Focus #2**:
1. Request with malicious `Host: <script>alert(1)</script>.test:80` returns `200 OK` with `&lt;script&gt;alert(1)&lt;/script&gt;.test` escaped and ZERO unescaped `<script>` tags.
2. `CheckPortAvailable` returns an error when a listener is already occupying the port, and succeeds when free.
3. `HTTPSFastClose` immediately closes TLS connections without hanging; `HTTPSLocalTLS` serves the escaped HTML block page over HTTPS.
4. `UpdateConfig` atomically updates brand/helpdesk text live without restarting the server; `RenderPreview` renders custom CSS cleanly.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/blockpage/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/blockpage/server.go`**

Use `html/template` for all dynamic fields (`BlockedDomain`, `ClientIP`, `BrandName`, `RegulationText`, `Message`, helpdesk links) and sanitize `CustomCSS` (strip `</style` sequence) so neither `Host` nor config fields can inject raw `<script>`. Validate custom HTML templates safely on `UpdateConfig` before swapping the `atomic.Pointer`.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/blockpage/... && go vet ./internal/blockpage/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/blockpage/
git commit -m "feat(blockpage): add built-in walled garden HTTP/HTTPS block page server"
```

---

### Task 7: Imperative Sync Coordinator (`Pending Sync` / `Sync Now`), RPZ Mirroring & 4-Node `dig` Diagnostics

**Files:**
- Create: `internal/syncer/syncer.go`
- Test: `internal/syncer/syncer_test.go`
- Create: `internal/diag/dig.go`
- Test: `internal/diag/dig_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `internal/pki.*`, `internal/cluster.Manager`, `internal/edge.*`, `internal/rpz.*`, `internal/blockpage.Server`, `github.com/miekg/dns`
- Produces:
  - `package syncer`:
    - Canonical `cluster_policies` keys: `KeyRRL = "rrl"`, `KeyReverseZones = "reverse_zones"`, `KeySubnetPolicies = "subnet_policies"`, `KeyLocalOverrides = "local_overrides"`, `KeyWhitelist = "whitelist"`, `KeyCustomBlocklist = "custom_blocklist"`, `KeyKomdigiConfig = "komdigi_config"`, `KeyBlockPageConfig = "blockpage_config"`, `KeyUnboundConfig = "unbound_config"`
    - `type SyncNodeResult struct { NodeID string; AppliedVersion uint64; KomdigiSerial uint32; RPZDomainCount int; ReloadMs uint64; Status string; Error string }`
    - `type PolicyDiff struct { NodeID string; AppliedVersion, TargetVersion int64; SyncStatus cluster.PolicySyncStatus; Policies []store.ClusterPolicy }`
    - `type Coordinator struct` with `NewCoordinator(dataDir string, st *store.Store, mgr *cluster.Manager, bundle *pki.Bundle, edgeClient *edge.Client, komdigi *rpz.KomdigiSyncer, bp *blockpage.Server, peerTimeout time.Duration) *Coordinator`
    - `func (c *Coordinator) ApplyLocalNow(ctx context.Context, actor string) (SyncNodeResult, error)` (reads all `cluster_policies`, loads Komdigi RPZ domains, writes `<DataDir>/snapshots/active-edge.bin` with `FLAG_ZSTD`, calls `edgeClient.ReloadSnapshot` if configured, updates `blockpage.Server`, persists `node_meta["applied_policy_version"]` + self peer heartbeat ONLY on success, logs audit `policy.sync_now`)
    - `func (c *Coordinator) PullKomdigiOrMirror(ctx context.Context, actor string) (rpz.SyncResult, error)` (if `direct_pull` or `RoleRPZPuller`, runs `komdigi.SyncOnce`; if `cluster_mirror` / `RoleRPZMirror`, pulls `GET https://<puller>/api/v1/internal/rpz/bundle` over `pki.NewPeerTransport` and verifies `X-Deka-RPZ-SHA256` via `ApplyMirroredBundle`, then compiles & hot-swaps `active-edge.bin`)
    - `func (c *Coordinator) PolicyDiff(ctx context.Context) (PolicyDiff, error)`
  - `package diag`:
    - `type DigRequest struct { Domain, QType string; UseTCP bool }`
    - `type DigRecord struct { Name, Type string; TTL uint32; Value string }`
    - `type DigResult struct { NodeID, Server, Domain, QType, Rcode string; Authoritative bool; LatencyMs float64; Answers, Authorities []DigRecord; Error string }`
    - `func RunDig(ctx context.Context, nodeID, serverAddr string, req DigRequest, timeout time.Duration) DigResult`

- [ ] **Step 1: Write failing tests in `internal/syncer/syncer_test.go` and `internal/diag/dig_test.go`**

Pin **Review Focus #5**:
1. Policy write advances `target_policy_version` to `3` while `applied_policy_version` stays `0` (`pending_sync`); calling `ApplyLocalNow` writes `active-edge.bin`, calls mock `deka-edge` IPC `RELOAD_SNAPSHOT`, updates `blockpage`, and advances `applied_policy_version` to `3` (`in_sync`).
2. Failed `RELOAD_SNAPSHOT` leaves `applied_policy_version` unchanged (`pending_sync`)!
3. `PullKomdigiOrMirror` in `cluster_mirror` mode downloads the `.list.zst` bundle from a mock mTLS `rpz_puller`, validates `X-Deka-RPZ-SHA256`, rejects tampered SHA-256, and triggers `RELOAD_SNAPSHOT`.
4. `diag.RunDig` queries an in-process mock `miekg/dns` server over UDP and TCP, returning `NOERROR`, `Authoritative`, `Answers`, and clean error reporting on timeout.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/syncer/... ./internal/diag/...`
Expected: FAIL with missing packages.

- [ ] **Step 3: Implement `internal/syncer/syncer.go` and `internal/diag/dig.go`**

Serialize `ApplyLocalNow` with a `sync.Mutex` so concurrent **Sync Now** clicks don't race snapshot writes.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -race -v ./internal/syncer/... ./internal/diag/... && go vet ./internal/syncer/... ./internal/diag/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/syncer/ internal/diag/
git commit -m "feat(syncer,diag): add imperative policy sync coordinator, RPZ mirror pull, and dig runner"
```

---

### Task 8: Control-Plane API Routes, `cmd/deka-dns` Integration & Multi-Node Imperative Sync E2E

**Files:**
- Modify: `internal/config/config.go`
- Create: `internal/api/dns_handlers.go`
- Modify: `internal/api/server.go`
- Test: `internal/api/dns_handlers_test.go`
- Modify: `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go`

**Interfaces:**
- Consumes: `internal/edge`, `internal/rpz`, `internal/reverse`, `internal/unbound`, `internal/blockpage`, `internal/syncer`, `internal/diag`
- Produces:
  - Optional `config.Config` fields (with backward-compatible defaults in `config.Default()`): `EdgeSocketPath` (`/run/deka-dns/edge.sock`), `EdgeDNSAddr` (`127.0.0.1:53`), `UnboundAddr` (`127.0.0.1:5353`), `UnboundControlAddr` (`127.0.0.1:8953`), `UnboundConfPath` (`/etc/unbound/unbound.conf.d/deka-dns.conf`), `BlockPageEnabled` (`false` by default in library/tests, configurable via YAML/flag), `BlockPageHTTPAddr` (`:80`), `BlockPageHTTPSAddr` (`:443`).
  - Optional `api.DNSServices` bundle attached via `Server.SetDNSServices(svc *DNSServices)` (keeping Milestone 1's `api.NewServer(...)` signature 100% backward compatible for existing tests!).
  - New REST endpoints in `internal/api/dns_handlers.go`:
    - Peer mTLS (`*.deka.internal` only): `GET /api/v1/internal/rpz/bundle`
    - `viewer+` local (also reachable via `/api/v1/nodes/{nodeId}/...`): `GET /api/v1/local/edge/stats`, `GET /api/v1/local/komdigi/status`, `GET /api/v1/local/policy-diff`, `GET /api/v1/local/unbound/snapshots`, `POST /api/v1/local/dig`
    - `operator+` local (also reachable via `/api/v1/nodes/{nodeId}/...`): `POST /api/v1/local/sync-now`, `POST /api/v1/local/komdigi/sync`, `POST /api/v1/local/edge/flush-cache`, `POST /api/v1/local/unbound/apply`, `POST /api/v1/local/unbound/rollback/{id}`, `POST /api/v1/local/unbound/flush`
    - `viewer+` cluster: `POST /api/v1/cluster/dig` (parallel fan-out across peers with partial-failure tolerance!)
    - `operator+` cluster: `POST /api/v1/cluster/sync-all-pending` (parallel fan-out to all online peers with `pending_sync`!), `POST /api/v1/cluster/rpz/import-preview`, `POST /api/v1/cluster/reverse/import-bind`, `POST /api/v1/cluster/blockpage/preview`

- [ ] **Step 1: Write failing tests in `internal/api/dns_handlers_test.go`**

Pin **Review Focus #1, #2, #4, #5**:
1. Two-node cluster (`ns1` `rpz_puller` + `ns2` `rpz_mirror`, plus offline `ns3`):
   - `ns1` syncs from mock Komdigi `AXFR`, `ns2` mirrors via `GET /api/v1/internal/rpz/bundle` (and non-mTLS browser request to `/api/v1/internal/rpz/bundle` gets `401`/`403`!).
   - `PUT /api/v1/cluster/policies/subnet_policies` bumps `target_policy_version` → `GET /api/v1/nodes/ns2/policy-diff` reports `pending_sync` even after gossip; `POST /api/v1/cluster/sync-all-pending` pushes to online `ns1`+`ns2` (reporting `ns3` unreachable without failing `200 OK`) and clears `ns1`+`ns2` to `in_sync`.
   - `POST /api/v1/cluster/dig` fans out across nodes and returns structured `DigResult` + `unreachable` for `ns3`.
   - `POST /api/v1/cluster/reverse/import-bind`, `POST /api/v1/cluster/rpz/import-preview`, and `POST /api/v1/cluster/blockpage/preview` (checking XSS escaping).
   - RBAC enforcement: `viewer` calling `POST /api/v1/local/sync-now` or `POST /api/v1/cluster/sync-all-pending` receives `403 Forbidden`.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/api/...`
Expected: FAIL with undefined `DNSServices` / routes.

- [ ] **Step 3: Implement `internal/config/config.go` extensions, `internal/api/dns_handlers.go`, `internal/api/server.go`, and `cmd/deka-dns/main.go` wiring**

- Wire `edge.Client`, `rpz.KomdigiSyncer`, `unbound.Manager`, `blockpage.Server` (started when `cfg.BlockPageEnabled` is true with preflight check), `syncer.Coordinator`, and background Komdigi polling loop (only when `komdigi_config.enabled == true`) cleanly into `cmd/deka-dns/main.go` with graceful shutdown.
- Keep `api.NewServer` signature untouched so all Milestone 1 tests continue passing without modification.

- [ ] **Step 4: Run full workspace verification gates (Go + Rust)**

Run:
```bash
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -count=1 -race -v ./...
go vet ./...
CGO_ENABLED=0 go build -o bin/deka-dns ./cmd/deka-dns
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/deka-dns-linux-arm64 ./cmd/deka-dns
./bin/deka-dns version
```
And verify Rust `edge/` remains green:
```bash
export RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo PATH="/home/dhedhy/.cargo/bin:$PATH"
cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
```
Expected: All Go and Rust tests PASS, `go vet` and `cargo clippy` exit 0, and both `amd64`/`arm64` static `deka-dns` binaries compile cleanly.

- [ ] **Step 5: Commit**

```bash
git add internal/config/ internal/api/ cmd/deka-dns/
git commit -m "feat(api,cli): wire Komdigi RPZ, Unbound, Block Page, Sync Now, and cluster dig endpoints"
```
