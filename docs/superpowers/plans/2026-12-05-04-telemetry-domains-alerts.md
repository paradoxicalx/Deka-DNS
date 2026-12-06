# Deka-DNS Milestone 4: ISP-Scale Telemetry Engine, Accessed Domains Explorer & Alerting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the ISP-scale observability and alerting layer of Deka-DNS: ingesting live `QueryEvent` batches from Rust `deka-edge` (`DRAIN_TELEMETRY`), collecting 5-second `deka-edge` + `unbound` + Linux `/proc` metrics, enforcing a bounded Top-K 50,000/hour exact pre-aggregator (`__other__` DGA flood protection), running an Adaptive Sampler (`250 rows/s` normal cap with `100%` priority for blocked & `SERVFAIL`/`REFUSED` events), persisting batched WAL writes under a `2 GB` Max DB Size Guard, streaming RAM-filtered live queries over WebSocket, powering Accessed Domains Explorer + safe CSV/JSON exports + 1-click Block/Whitelist (`Pending Sync`-safe), and evaluating alerts with multi-target Webhooks.

**Architecture:** `deka-edge` pushes events into a lock-free/non-blocking ring buffer and never touches disk or SQLite. On the Go control plane (`deka-dns`), a background `Pipeline` drains `DRAIN_TELEMETRY` batches over `/run/deka-dns/edge.sock` and fans them in RAM to three independent consumers: (1) `StreamHub` evaluating live WebSocket filters before per-subscriber rate throttling, (2) `Aggregator` computing exact hourly rollups with a strict `50,000` Top-K cap per hour (`__other__` bucket) and `90d` retention, and (3) `Sampler` + batched `QueryWriter` (`1s` / `500` rows) writing sampled raw `query_events` guarded by configurable retention (`1h`–`7d`, default `24h`) and a `2 GB` DB+WAL size guard. Meanwhile, `Collector` polls `Edge.Stats`, `Unbound.Stats`, and host `/proc` every `5s` (`node_metrics_raw` + `node_metrics_5m` rollup), and `alerts.Evaluator` tracks `firing`→`resolved` state transitions and dispatches formatted webhooks (`generic_json`, `discord`, `telegram`, `slack`).

**Tech Stack:** Go `1.26+` (`CGO_ENABLED=0`), `modernc.org/sqlite` (`WAL`), `github.com/gorilla/websocket`, stdlib `encoding/csv`, `net/netip`, `net/http`, `syscall`.

**Spec:** [docs/superpowers/specs/2026-12-05-deka-dns-design.md](../specs/2026-12-05-deka-dns-design.md)

### Milestone Roadmap (5 Independent Plans)
1. **Plan 1 (Complete):** Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)
2. **Plan 2 (Complete):** Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)
3. **Plan 3 (Complete):** Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)
4. **Plan 4 (this document):** ISP Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)
5. **Plan 5:** Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)

## Global Constraints

- **Workspace & Toolchain:** Project root `/home/dhedhy/Project/Deka-DNS`; Go `1.26.5` (`/home/dhedhy/Apps/go-sdk/go/bin/go`, `CGO_ENABLED=0`); Rust `1.99.1` (`RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo`, `/home/dhedhy/.cargo/bin`). Every Go task must pass `go test -race ./...`, `go vet ./...`, and `CGO_ENABLED=0 go build ./cmd/deka-dns`.
- **Exact Rust `deka-edge` IPC Telemetry Contract (`edge/src/telemetry.rs` ↔ `internal/edge/ipc_client.go`):** Drain returns `DrainTelemetryResponse{DroppedEvents, Events}` with `QueryEvent{Ts, ClientIP, SubnetGroup, Domain, QType, Rcode, Action, RuleSource, LatencyUs, CacheHit}` and `EdgeCounters` (`TotalQueries`, `CacheHits`, `CacheMisses`, `BlockedKomdigi`, `BlockedCustom`, `RefusedCount`, `ServfailCount`, `RrlDrops`, `RrlSlips`, `ReverseAuthHits`, `DroppedEvents`). Do NOT modify Rust `edge/` code.
- **Non-Blocking ISP Telemetry & Disk Cap (Architecture Invariant #7):**
  - Hourly rollups enforce **Top-K 50,000 domains** & **50,000 client IPs** per hour bucket; excess unique entries fold cleanly into `__other__` (`90d` rollup retention).
  - Adaptive Sampling supports `adaptive` (default), `full`, and `rollups_only`; `adaptive` caps raw `query_events` at `250 rows/s` while passing **100%** of blocked queries (`action` blocked / `rule_source` `komdigi` or `custom_blocklist`) and error responses (`SERVFAIL` / `REFUSED`).
  - Batched SQLite WAL writer flushes at `500` rows or `1s`; raw `query_events` retention defaults to `24h` (`1h`–`168h` configurable); **Max DB Size Guard (`2 GB` default)** prunes oldest `query_events` batches first before the database can grow unbounded.
- **Live WebSocket Security & Non-Blocking Throttle:** `/api/v1/local/ws/queries` MUST enforce `checkWebSocketOrigin(r)`, evaluate query filters in RAM before per-subscriber rate throttling (`50`–`100 rows/s`), support pause/resume control messages, and drop slow subscribers' queue items cleanly without blocking the telemetry pipeline.
- **CSV Export Safety:** CSV exports stream rows cleanly using RFC 4180 `encoding/csv` and neutralize CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r` prefixes escaped with leading `'`).
- **Strictly Imperative `Pending Sync` Preserved:** 1-click quick Block / Whitelist (`POST /api/v1/cluster/telemetry/quick-action`) mutates `cluster_policies` (`custom_blocklist` / `whitelist`) and increments `target_policy_version`, leaving nodes in `pending_sync` until explicit **Sync Now** / **Sync All Pending**.
- **Backward Compatibility:** Keep `api.NewServer(st, bundle, tm, mgr, peerTimeout)` signature UNCHANGED; attach Milestone 4 dependencies via `Server.SetTelemetryServices(svc *TelemetryServices)` (`atomic.Pointer[TelemetryServices]`), returning `503 Service Unavailable` JSON if unset.
- **Strict Commit Attribution:** Every git commit MUST use only the repository owner's configured git identity (`Dedy S.N Putra <paradoxical.attack@gmail.com>`); NEVER include any AI agent or other person as Author, Committer, or `Co-Authored-By` trailer.

## Review Focus

1. **Top-K 50,000 cap & `__other__` overflow accuracy under DGA / random-subdomain flood:** Under >50,000 distinct domains or client IPs within the same hour bucket, unique DB keys per `(hour_ts, domain)` and `(hour_ts, client_ip)` remain strictly bounded at `<= 50,000 + 1` while total query/blocked/error sums remain 100% exact via `__other__`. *(Pinned in Task 2)*
2. **Adaptive Sampling 250/s + 100% blocked/error priority + 2 GB DB Size Guard:** Above 250 QPS in `adaptive` mode, normal allowed traffic caps at `250/s` without starvation while 100% of blocked and `SERVFAIL`/`REFUSED` events persist; `EnforceDBSizeGuard` deletes oldest `query_events` batches when DB+WAL exceeds `maxDBBytes`. *(Pinned in Task 3)*
3. **Server-side filtered Live WebSocket stream & slow-client safety:** Domain wildcard/substring, IP/CIDR, subnet, qtype, rcode, action, and `only_blocked` filters evaluate in RAM; per-subscriber rate throttling never stalls non-matching or slow clients; cross-origin upgrades are rejected. *(Pinned in Task 5 & Task 7)*
4. **Alert Evaluator state machine & Webhook dispatcher:** Cooldown deduplication, `firing` → `resolved` lifecycle (Peer Offline >30s, Edge/Unbound down, Komdigi sync error / stale SOA, SERVFAIL / RRL spike, Disk >85%), webhook payload formatting (`generic_json`, `discord`, `telegram`, `slack`), and HTTP/S scheme validation. *(Pinned in Task 6)*
5. **Cluster Accessed Domains fan-out, CSV injection defense & `deka-edge`→`deka-dns` E2E:** Multi-node fan-out tolerates unreachable peers (`200 OK` + `unreachable`), CSV neutralizes formula cells (`=CMD...`), 1-click quick Block/Whitelist leaves offline/un-synced peers in `pending_sync`, and live `QueryEvent` flow works end-to-end. *(Pinned in Task 7 & Task 8)*

---

## File Map

- Create: `internal/store/migrations/003_telemetry_alerts.sql` — Tables for raw/5m node metrics, hourly Top-K stats (`domain`, `client`, `subnet`, `qtype`), sampled `query_events`, and `alert_events`.
- Modify: `internal/store/models.go` — Structs for metrics, rollups, query events, alert events, and Explorer filters/results.
- Create: `internal/store/telemetry_store.go`, `internal/store/telemetry_store_test.go` — Batched SQLite transactions, Explorer aggregations/filters, retention pruning, DB size accounting (`DatabaseSizeBytes`), oldest `query_events` pruning, and alert CRUD.
- Create: `internal/telemetry/aggregator.go`, `internal/telemetry/aggregator_test.go` — Exact in-memory hourly pre-aggregator with Top-K `50,000` cap and `__other__` overflow bucket.
- Create: `internal/telemetry/sampler.go`, `internal/telemetry/writer.go`, `internal/telemetry/sampler_test.go` — Adaptive/Full/RollupsOnly sampler + batched WAL `QueryWriter` + retention & `2 GB` DB size guard worker.
- Create: `internal/telemetry/collector.go`, `internal/telemetry/pipeline.go`, `internal/telemetry/collector_test.go` — 5s Edge + Unbound + `/proc` metrics collector + `5m` rollup, and `DRAIN_TELEMETRY` ingestion pipeline.
- Create: `internal/telemetry/stream.go`, `internal/telemetry/stream_test.go` — RAM-filtered, rate-throttled, non-blocking WebSocket `StreamHub`.
- Create: `internal/alerts/rules.go`, `internal/alerts/evaluator.go`, `internal/alerts/webhook.go`, `internal/alerts/alerts_test.go` — Alert rules config, `firing`/`resolved` state machine, and multi-target Webhook dispatcher (`generic_json`/`discord`/`telegram`/`slack`).
- Create: `internal/api/telemetry_handlers.go`, `internal/api/alerts_handlers.go`, `internal/api/telemetry_alerts_test.go`, Modify: `internal/api/server.go` — REST/WebSocket Explorer & Alerting routes, `Server.SetTelemetryServices`, CSV streaming export, 1-click quick Block/Whitelist, and cluster fan-out.
- Modify: `internal/config/config.go`, `internal/syncer/syncer.go`, `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go` — Config defaults, canonical policy keys (`telemetry_config`, `alert_rules`, `webhooks`), and node lifecycle wiring + full E2E.

---

### Task 1: SQLite Migration `003_telemetry_alerts.sql` & Telemetry/Alert Store Repositories

**Files:**
- Create: `internal/store/migrations/003_telemetry_alerts.sql`
- Modify: `internal/store/models.go`
- Create: `internal/store/telemetry_store.go`
- Test: `internal/store/telemetry_store_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `modernc.org/sqlite`
- Produces:
  - Migration `003_telemetry_alerts.sql`:
    - `node_metrics_raw (ts INTEGER PRIMARY KEY, qps REAL, l1_hit_ratio REAL, unbound_hit_ratio REAL, avg_latency_ms REAL, blocked_count INTEGER, rrl_drops INTEGER, servfail_count INTEGER, dropped_events INTEGER, cpu_pct REAL, mem_used_mb REAL, mem_total_mb REAL, disk_used_pct REAL)`
    - `node_metrics_5m (bucket_ts INTEGER PRIMARY KEY, qps_avg REAL, qps_max REAL, l1_hit_ratio REAL, unbound_hit_ratio REAL, avg_latency_ms REAL, blocked_count INTEGER, rrl_drops INTEGER, servfail_count INTEGER, cpu_pct REAL, mem_used_mb REAL, disk_used_pct REAL)`
    - `domain_hourly_stats (hour_ts INTEGER NOT NULL, domain TEXT NOT NULL, total_count INTEGER NOT NULL DEFAULT 0, blocked_count INTEGER NOT NULL DEFAULT 0, cache_hit_count INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0, latency_sum_us INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour_ts, domain))`
    - `client_hourly_stats (hour_ts INTEGER NOT NULL, client_ip TEXT NOT NULL, subnet_group TEXT NOT NULL DEFAULT '', total_count INTEGER NOT NULL DEFAULT 0, blocked_count INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour_ts, client_ip))`
    - `subnet_hourly_stats (hour_ts INTEGER NOT NULL, subnet_group TEXT NOT NULL, total_count INTEGER NOT NULL DEFAULT 0, blocked_count INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour_ts, subnet_group))`
    - `qtype_hourly_stats (hour_ts INTEGER NOT NULL, qtype TEXT NOT NULL, rcode TEXT NOT NULL, total_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour_ts, qtype, rcode))`
    - `query_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client_ip TEXT NOT NULL, subnet_group TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL, qtype TEXT NOT NULL, rcode TEXT NOT NULL, action TEXT NOT NULL, rule_source TEXT NOT NULL DEFAULT '', latency_us INTEGER NOT NULL DEFAULT 0, cache_hit INTEGER NOT NULL DEFAULT 0)` + indexes `idx_query_events_ts(ts DESC)`, `idx_query_events_domain_ts(domain, ts DESC)`, `idx_query_events_action_ts(action, ts DESC)`
    - `alert_events (id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_type TEXT NOT NULL, node_id TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL, message TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}', triggered_at INTEGER NOT NULL, resolved_at INTEGER NOT NULL DEFAULT 0, acked_by TEXT NOT NULL DEFAULT '', acked_at INTEGER NOT NULL DEFAULT 0)` + index `idx_alert_events_status_ts(status, triggered_at DESC)`
  - `package store`:
    - Structs (all JSON `snake_case`): `NodeMetricsRaw`, `NodeMetrics5m`, `DomainHourlyStat`, `ClientHourlyStat`, `SubnetHourlyStat`, `QTypeHourlyStat`, `QueryEventRow`, `AlertEvent`, `TelemetryQueryFilter`, `TelemetrySummary`, `DomainDrilldown`
    - Store methods:
      - `InsertNodeMetricsRaw`, `UpsertNodeMetrics5m`, `ListNodeMetrics`
      - `UpsertHourlyRollups(ctx, domains []DomainHourlyStat, clients []ClientHourlyStat, subnets []SubnetHourlyStat, qtypes []QTypeHourlyStat)` (atomic additive `ON CONFLICT DO UPDATE SET total_count = total_count + excluded.total_count, ...` in one transaction!)
      - `InsertQueryEventsBatch(ctx, events []QueryEventRow) error` (prepared statement inside one transaction)
      - `QueryTelemetrySummary(ctx, fromTS, toTS int64, topLimit int) (TelemetrySummary, error)`
      - `ListDomainRollups(ctx, fromTS, toTS int64, search string, onlyBlocked bool, limit, offset int) ([]DomainHourlyStat, error)`
      - `GetDomainDrilldown(ctx, domain string, fromTS, toTS int64, rawLimit int) (DomainDrilldown, error)`
      - `QueryRawEvents(ctx, filter TelemetryQueryFilter) ([]QueryEventRow, int, error)`
      - `PruneTelemetryBefore(ctx, rawBeforeTS, metricsRawBeforeTS, metrics5mBeforeTS, rollupsBeforeTS int64) error`
      - `DatabaseSizeBytes(ctx) (int64, error)` (sums main `.db` + `-wal` + `-shm` files on disk, or SQLite `page_count * page_size` if in-memory)
      - `PruneOldestQueryEvents(ctx, batchSize int) (int64, error)`
      - `UpsertAlertEvent`, `GetActiveAlertByKey(ctx, ruleType, nodeID string)`, `ListAlertEvents(ctx, status string, limit int)`, `AckAlertEvent(ctx, id, actor string, ackedAt int64)`

- [ ] **Step 1: Write failing tests in `internal/store/telemetry_store_test.go`**

Test migration `003` idempotency, additive `UpsertHourlyRollups`, batched `InsertQueryEventsBatch`, `QueryTelemetrySummary` + `ListDomainRollups` + `GetDomainDrilldown` + filtered `QueryRawEvents`, `PruneTelemetryBefore`, `DatabaseSizeBytes` + `PruneOldestQueryEvents`, and alert event CRUD/ack.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/store/...`
Expected: FAIL with missing types/methods.

- [ ] **Step 3: Implement `003_telemetry_alerts.sql`, models, and `internal/store/telemetry_store.go`**

Ensure `Migrate()` automatically applies sorted `migrations/*.sql` files cleanly (verify `db.go`'s migration loader handles `003_telemetry_alerts.sql` cleanly!).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/store/... && go vet ./internal/store/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/store/
git commit -m "feat(store): add telemetry rollups, sampled query events, and alerts schema"
```

---

### Task 2: Exact In-Memory Hourly Pre-Aggregator with Top-K 50,000 Cap (`__other__`)

**Files:**
- Create: `internal/telemetry/aggregator.go`
- Test: `internal/telemetry/aggregator_test.go`

**Interfaces:**
- Consumes: `internal/edge.QueryEvent`, `internal/store.Store`
- Produces:
  - `package telemetry`:
    - Constants: `DefaultTopKCap = 50000`, `OtherBucket = "__other__"`
    - `type Aggregator struct` with `NewAggregator(st *store.Store, maxTopK int) *Aggregator`
    - `func (a *Aggregator) Ingest(events []edge.QueryEvent)` (normalized lowercase domain/qtype/rcode, computes `hour_ts = ts - (ts % 3600)` in UTC; maintains per-hour maps capped at `maxTopK` unique `domain` keys and `maxTopK` unique `client_ip` keys, folding any new key beyond `maxTopK` into `OtherBucket = "__other__"`!)
    - `func (a *Aggregator) Flush(ctx context.Context) error` (atomically drains accumulated deltas and persists via `st.UpsertHourlyRollups`, restoring deltas on DB error so no exact counts are lost!)
    - `func (a *Aggregator) Start(ctx context.Context, flushInterval time.Duration)` (periodically flushes and runs a final flush on shutdown)

- [ ] **Step 1: Write failing tests in `internal/telemetry/aggregator_test.go`**

Pin **Review Focus #1**:
1. With `maxTopK = 5` (and verified helper behavior at scale), ingest 25,000 distinct random DGA-like domains (`sub00001.evil.test` ...): verify distinct DB rows in `domain_hourly_stats` never exceed `maxTopK + 1` (`__other__`), while `SUM(total_count)` and `SUM(blocked_count)` match exact input totals 100%!
2. Repeat for `client_hourly_stats` (`maxTopK` unique IPs + `__other__` IP overflow).
3. Verify `subnet_hourly_stats` and `qtype_hourly_stats` exact rollups, plus DB flush failure preserving pending deltas for the next successful `Flush`.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/telemetry/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/telemetry/aggregator.go`**

Track active hours and prune stale already-flushed past hours' cardinality sets (`seenDomains`/`seenClients`) safely (Wait: once an hour's flushed map tracks up to `maxTopK` seen keys across flushes in memory so multiple flushes within the same hour stay `<= maxTopK`, evict old hour `seenDomains`/`seenClients` entries older than 2 hours so RAM never grows unbounded across days!).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/telemetry/... && go vet ./internal/telemetry/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/telemetry/aggregator.go internal/telemetry/aggregator_test.go
git commit -m "feat(telemetry): add exact hourly pre-aggregator with Top-K 50k cap"
```

---

### Task 3: Adaptive Sampler, Batched WAL Writer, Retention & 2 GB DB Size Guard

**Files:**
- Create: `internal/telemetry/sampler.go`
- Create: `internal/telemetry/writer.go`
- Test: `internal/telemetry/sampler_test.go`

**Interfaces:**
- Consumes: `internal/edge.QueryEvent`, `internal/store.Store`
- Produces:
  - `package telemetry`:
    - `type SamplingMode string` (`ModeAdaptive = "adaptive"`, `ModeFull = "full"`, `ModeRollupsOnly = "rollups_only"`)
    - `type Config struct { Mode SamplingMode \`json:"mode"\`; RawMaxPerSec int \`json:"raw_max_per_sec"\`; RawRetentionHours int \`json:"raw_retention_hours"\`; MetricsRawHours int \`json:"metrics_raw_hours"\`; RollupRetentionDays int \`json:"rollup_retention_days"\`; MaxDBBytes int64 \`json:"max_db_bytes"\` }`
    - `func DefaultConfig() Config` (`ModeAdaptive`, `RawMaxPerSec: 250`, `RawRetentionHours: 24`, `MetricsRawHours: 24`, `RollupRetentionDays: 90`, `MaxDBBytes: 2 << 30`)
    - `func IsPriorityEvent(ev edge.QueryEvent) bool` (returns `true` for blocked actions `block`/`blocked`/`block_page_redirect`/`nx_domain`/`no_data`/`cname_block` or `rule_source` `komdigi`/`custom_blocklist`, and for `SERVFAIL` or `REFUSED` rcodes!)
    - `type Sampler struct` with `NewSampler(cfg Config)` + `UpdateConfig(cfg Config)` + `ShouldStoreRaw(ev edge.QueryEvent, now time.Time) bool`
    - `type QueryWriter struct` with `NewQueryWriter(st *store.Store, sampler *Sampler, batchSize int, flushInterval time.Duration, guardInterval time.Duration)`
    - `func (w *QueryWriter) Enqueue(events []edge.QueryEvent)` (non-blocking channel/queue with atomic dropped counter if saturated!)
    - `func (w *QueryWriter) FlushNow(ctx context.Context) error`
    - `func (w *QueryWriter) EnforceDBSizeGuard(ctx context.Context) (prunedRows int64, err error)`
    - `func (w *QueryWriter) RunRetention(ctx context.Context) error`
    - `func (w *QueryWriter) Start(ctx context.Context)`

- [ ] **Step 1: Write failing tests in `internal/telemetry/sampler_test.go`**

Pin **Review Focus #2**:
1. Under 1,000 events/sec in `ModeAdaptive` with `RawMaxPerSec = 250`: normal `NOERROR`/`allow` events stored in a 1-second window stay `<= 250`, while **100%** of blocked events (`komdigi`/`custom_blocklist`) and `SERVFAIL`/`REFUSED` events in the same second are stored (`ShouldStoreRaw == true`).
2. `ModeFull` passes 100% of events; `ModeRollupsOnly` passes 0% (even priority raw rows skipped, since rollups handle stats and live WS stream handles real-time).
3. `QueryWriter` flushes batches of 500 or on `1s` timer cleanly and flushes remaining events on `ctx` shutdown.
4. `EnforceDBSizeGuard` deletes oldest `query_events` batches when `DatabaseSizeBytes` exceeds a tight test limit (e.g., `64 KiB` in test), preserving newer rows and keeping SQLite usable.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/telemetry/...`
Expected: FAIL with missing `Sampler` / `QueryWriter`.

- [ ] **Step 3: Implement `internal/telemetry/sampler.go` and `internal/telemetry/writer.go`**

Use monotonic second-window or token-bucket accounting under a lightweight mutex for `Sampler` (checking `IsPriorityEvent(ev)` FIRST before consuming the normal `RawMaxPerSec` budget so blocked/error events never exhaust or depend on normal allowance!).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/telemetry/... && go vet ./internal/telemetry/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/telemetry/sampler.go internal/telemetry/writer.go internal/telemetry/sampler_test.go
git commit -m "feat(telemetry): add adaptive priority sampler, batched WAL writer, and DB size guard"
```

---

### Task 4: 5-Second Metrics Collector (`deka-edge` + `unbound` + `/proc`) & `DRAIN_TELEMETRY` Pipeline

**Files:**
- Create: `internal/telemetry/collector.go`
- Create: `internal/telemetry/pipeline.go`
- Test: `internal/telemetry/collector_test.go`

**Interfaces:**
- Consumes: `internal/edge.Client` (`Stats`, `DrainTelemetry`), `internal/unbound.Manager` (`Stats`), `internal/store.Store`
- Produces:
  - `package telemetry`:
    - `type HostMetrics struct { CPUPct, MemUsedMB, MemTotalMB, DiskUsedPct float64 }`
    - `type HostStatsReader interface { Read(ctx context.Context, dataDir string) (HostMetrics, error) }` (with Linux `/proc/stat`, `/proc/meminfo`, and `syscall.Statfs` default implementation)
    - `type Collector struct` with `NewCollector(dataDir string, st *store.Store, edgeClient EdgeStatsProvider, unboundMgr UnboundStatsProvider, hostReader HostStatsReader, interval time.Duration) *Collector`
    - `func (c *Collector) CollectOnce(ctx context.Context, now time.Time) (store.NodeMetricsRaw, error)` (computes deltas from previous cumulative `EdgeCounters`, guards against counter resets / negative deltas on `deka-edge` restart, parses Unbound `stats_noreset` hit ratio / avg recursion time, persists `node_metrics_raw` + 5m bucket rollup `node_metrics_5m`, and tracks `Latest()` atomic snapshot for health/alert evaluation!)
    - `func (c *Collector) Start(ctx context.Context)`
    - `type Pipeline struct` with `NewPipeline(edgeClient EdgeTelemetryProvider, agg *Aggregator, writer *QueryWriter, stream *StreamHub, maxBatch int, drainInterval time.Duration) *Pipeline` (use narrow interface so `Pipeline` compiles cleanly even before or alongside Task 5 `StreamHub`, or define `EventConsumer` / optional stream interface)
    - `func (p *Pipeline) DrainOnce(ctx context.Context) (int, uint64, error)` (calls `DrainTelemetry(ctx, maxBatch)` and dispatches events non-blockingly to `stream`, `agg`, and `writer`, updating cumulative `dropped_events` metrics)
    - `func (p *Pipeline) Start(ctx context.Context)` (loops on `drainInterval` e.g. `250ms` until `ctx.Done()`, doing a final drain before return)

- [ ] **Step 1: Write failing tests in `internal/telemetry/collector_test.go`**

Test:
1. `CollectOnce` computes exact QPS, `L1HitRatio`, `BlockedCount`, `RRLDrops`, `ServfailCount` deltas between consecutive polls and handles `deka-edge` restart (counter reset where new < prev) cleanly without negative QPS!
2. `ParseProcStat` & `ParseProcMeminfo` unit tests against sample Linux `/proc` fixtures + `CollectOnce` Unbound `total.num.queries`/`total.num.cachehits`/`histogram` stats parsing + `node_metrics_5m` rollup.
3. `Pipeline.DrainOnce` drains mock `EdgeTelemetryProvider` batches and delivers identical events to `Aggregator` + `QueryWriter` + mock subscriber!

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/telemetry/...`
Expected: FAIL with missing `Collector` / `Pipeline`.

- [ ] **Step 3: Implement `internal/telemetry/collector.go` and `internal/telemetry/pipeline.go`**

Handle `edgeClient == nil` or `unboundMgr == nil` or transient IPC errors gracefully without crashing the collector loop (expose atomic `EdgeUp()` / `UnboundUp()` / `LastCollectError()` status for Milestone 4 Alert Evaluator!).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/telemetry/... && go vet ./internal/telemetry/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/telemetry/collector.go internal/telemetry/pipeline.go internal/telemetry/collector_test.go
git commit -m "feat(telemetry): add 5s edge/unbound/host metrics collector and drain pipeline"
```

---

### Task 5: Server-Side Filtered Live WebSocket Query Stream Hub

**Files:**
- Create: `internal/telemetry/stream.go`
- Test: `internal/telemetry/stream_test.go`
- Modify (if needed): `internal/telemetry/pipeline.go` (wire `*StreamHub` or interface cleanly)

**Interfaces:**
- Consumes: `internal/edge.QueryEvent`, `net/netip`
- Produces:
  - `package telemetry`:
    - `type StreamFilter struct { Domain string \`json:"domain,omitempty"\`; ClientIP string \`json:"client_ip,omitempty"\`; SubnetGroup string \`json:"subnet_group,omitempty"\`; QType string \`json:"qtype,omitempty"\`; Rcode string \`json:"rcode,omitempty"\`; Action string \`json:"action,omitempty"\`; OnlyBlocked bool \`json:"only_blocked,omitempty"\`; MaxPerSec int \`json:"max_per_sec,omitempty"\`; Paused bool \`json:"paused,omitempty"\` }`
    - `func CompileFilter(f StreamFilter) (CompiledFilter, error)` (parses wildcard glob like `*.ads.*` or `ads.example.com`, optional CIDR `192.168.88.0/24` or single IP via `netip.ParsePrefix`/`netip.ParseAddr`, and normalizes case)
    - `type Subscriber struct` with `C() <-chan StreamMessage`, `UpdateFilter(f StreamFilter) error`, `Dropped() uint64`, `Close()`
    - `type StreamHub struct` with `NewStreamHub(bufSize int) *StreamHub`
    - `func (h *StreamHub) Subscribe(f StreamFilter) (*Subscriber, error)`
    - `func (h *StreamHub) Unsubscribe(sub *Subscriber)`
    - `func (h *StreamHub) Publish(events []edge.QueryEvent)` (evaluates `CompiledFilter` in RAM per active subscriber BEFORE per-subscriber 1s rate limit (`default 50/s`, capped `<= 100/s`) and BEFORE non-blocking `select { case ch <- msg: default: dropped++ }`, never blocking `Publish`!)

- [ ] **Step 1: Write failing tests in `internal/telemetry/stream_test.go`**

Pin **Review Focus #3**:
1. Wildcard domain (`*.gambling.*`), CIDR client IP (`192.168.88.0/24`), `qtype`, `rcode`, and `only_blocked` filters drop non-matching events in RAM before counting against subscriber throttle or channel queue.
2. Subscriber throttle limits delivery to `<= maxPerSec` (`50/s` default, capped `<= 100/s`) and increments `Dropped()`.
3. Full subscriber channel (`slow consumer`) drops non-blockingly in `Publish` without blocking `Publish` or slowing another active subscriber.
4. `UpdateFilter` pauses/resumes delivery live without disconnecting.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/telemetry/...`
Expected: FAIL with missing `StreamHub` / `StreamFilter`.

- [ ] **Step 3: Implement `internal/telemetry/stream.go`**

Validate filter inputs cleanly (`netip.ParsePrefix` / `netip.ParseAddr` errors return clear error to WebSocket client), cap `MaxPerSec` to `[1, 100]` (default `50`), and guard `Subscribe`/`Unsubscribe`/`Publish`/`Close` cleanly against channel-close races (`close` under lock / `done` channel).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/telemetry/... && go vet ./internal/telemetry/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/telemetry/stream.go internal/telemetry/stream_test.go internal/telemetry/pipeline.go
git commit -m "feat(telemetry): add RAM-filtered, throttled non-blocking live query stream hub"
```

---

### Task 6: Alert Evaluator & Multi-Target Webhook Dispatcher

**Files:**
- Create: `internal/alerts/rules.go`
- Create: `internal/alerts/evaluator.go`
- Create: `internal/alerts/webhook.go`
- Test: `internal/alerts/alerts_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `internal/telemetry.Collector` (or snapshot interface)
- Produces:
  - `package alerts`:
    - Rule types: `RulePeerOffline = "peer_offline"`, `RuleEdgeDown = "edge_down"`, `RuleUnboundDown = "unbound_down"`, `RuleKomdigiFailed = "komdigi_sync_failed"`, `RuleKomdigiStale = "komdigi_stale"`, `RuleServfailSpike = "servfail_spike"`, `RuleRRLSpike = "rrl_drop_spike"`, `RuleDiskHigh = "disk_high"`
    - `type RulesConfig struct` (thresholds & toggles in `snake_case` JSON: `PeerOfflineSeconds` default `30`, `KomdigiStaleSeconds` default `86400`, `ServfailSpikeThreshold` default `50`, `RRLSpikeThreshold` default `100`, `DiskHighPct` default `85`, `CooldownSeconds` default `300`, `Enabled` bool)
    - `type WebhookType string` (`WebhookGenericJSON = "generic_json"`, `WebhookDiscord = "discord"`, `WebhookTelegram = "telegram"`, `WebhookSlack = "slack"`)
    - `type WebhookTarget struct` (`ID`, `Name`, `Type WebhookType`, `URL`, `TelegramChatID`, `Enabled`, `MinSeverity`)
    - `type StateProvider interface` (returns current node ID, peers list, latest metrics/EdgeUp/UnboundUp, and KomdigiSyncState)
    - `type Dispatcher interface { Send(ctx context.Context, target WebhookTarget, alert store.AlertEvent) error }`
    - `type HTTPWebhookDispatcher struct` with `NewHTTPWebhookDispatcher(timeout time.Duration, allowPrivate bool) *HTTPWebhookDispatcher` (validates `http://` or `https://` scheme, formats provider-specific JSON payloads for `generic_json`, `discord`, `telegram`, `slack`, bounds response reads, retries transient 5xx/transport errors up to 2 times)
    - `type Evaluator struct` with `NewEvaluator(st *store.Store, state StateProvider, dispatcher Dispatcher)`
    - `func (e *Evaluator) EvaluateOnce(ctx context.Context, now time.Time) ([]store.AlertEvent, error)` (transitions conditions `ok -> firing` persisted in `alert_events` + webhook dispatch honoring `CooldownSeconds`, and `firing -> resolved` updating `resolved_at` + optional recovery notification!)
    - `func (e *Evaluator) Start(ctx context.Context, interval time.Duration)`

- [ ] **Step 1: Write failing tests in `internal/alerts/alerts_test.go`**

Pin **Review Focus #4**:
1. Peer unseen for `>30s`, `edge_down`, `unbound_down`, `komdigi_sync_failed` / `komdigi_stale`, `servfail_spike`, `rrl_drop_spike`, and `disk_high` (`>85%`) each transition cleanly to `firing`, emit webhook once within `CooldownSeconds` (deduplicated on consecutive ticks!), and auto-transition to `resolved` (`resolved_at > 0`) when healthy again.
2. `HTTPWebhookDispatcher` sends valid formatted JSON payloads for `generic_json`, `discord`, `telegram`, and `slack` to an `httptest.Server`, retries once on HTTP `503` -> `200`, and rejects non-HTTP(S) schemes (`file://`, `ftp://`).

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/alerts/...`
Expected: FAIL with missing package.

- [ ] **Step 3: Implement `internal/alerts/rules.go`, `internal/alerts/evaluator.go`, and `internal/alerts/webhook.go`**

Ensure `EvaluateOnce` loads `alert_rules` and `webhooks` from `cluster_policies` (falling back cleanly to `DefaultRulesConfig()` when absent) and logs/continues gracefully if one webhook target fails without aborting remaining targets or alert persistence.

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/alerts/... && go vet ./internal/alerts/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/alerts/
git commit -m "feat(alerts): add alert rules evaluator and multi-target webhook dispatcher"
```

---

### Task 7: Accessed Domains Explorer, Live WS, CSV Export & Alerting REST API

**Files:**
- Create: `internal/api/telemetry_handlers.go`
- Create: `internal/api/alerts_handlers.go`
- Modify: `internal/api/server.go`
- Test: `internal/api/telemetry_alerts_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `internal/telemetry.*`, `internal/alerts.*`, `internal/auth.*`, `internal/syncer.*`
- Produces:
  - `package api`:
    - `type TelemetryServices struct { Collector *telemetry.Collector; Aggregator *telemetry.Aggregator; Writer *telemetry.QueryWriter; StreamHub *telemetry.StreamHub; Evaluator *alerts.Evaluator; Dispatcher alerts.Dispatcher }`
    - `func (s *Server) SetTelemetryServices(svc *TelemetryServices)` (thread-safe `atomic.Pointer`, keeping `NewServer(...)` signature untouched!)
    - Local routes on `s.localMux` (also reachable via `/api/v1/nodes/{nodeId}/...`):
      - `viewer+`: `GET /api/v1/local/metrics`, `GET /api/v1/local/telemetry/summary`, `GET /api/v1/local/telemetry/domains`, `GET /api/v1/local/telemetry/domains/{domain}`, `GET /api/v1/local/telemetry/queries`, `GET /api/v1/local/telemetry/export`, `GET /api/v1/local/ws/queries`, `GET /api/v1/local/alerts`
      - `operator+`: `POST /api/v1/local/alerts/ack/{id}`
    - Cluster routes on `authedMux`:
      - `viewer+`: `GET /api/v1/cluster/telemetry/summary`, `GET /api/v1/cluster/telemetry/domains`, `GET /api/v1/cluster/telemetry/queries`, `GET /api/v1/cluster/telemetry/export`, `GET /api/v1/cluster/alerts` (parallel fan-out over `peers` with `s.peerTimeout`, partial-failure `unreachable` tolerance, deterministic merge/sort!)
      - `operator+`: `POST /api/v1/cluster/telemetry/quick-action` (`{"domain":"...","action":"block"|"whitelist"}` -> updates `cluster_policies["custom_blocklist"]` or `cluster_policies["whitelist"]` cleanly, bumps `target_policy_version`, records audit log, preserves `Pending Sync`!), `POST /api/v1/cluster/alerts/ack/{id}`, `POST /api/v1/cluster/alerts/test-webhook`

- [ ] **Step 1: Write failing tests in `internal/api/telemetry_alerts_test.go`**

Pin **Review Focus #3 & #5**:
1. Multi-node Explorer (`ns1` + `ns2` online, `ns3` offline):
   - `GET /api/v1/cluster/telemetry/summary`, `/domains`, `/queries` return merged cluster totals + `unreachable: [{node_id:"ns3"...}]` with HTTP `200 OK`.
   - `GET /api/v1/local/telemetry/domains/{domain}` returns drill-down stats & recent hits.
   - `GET /api/v1/cluster/telemetry/export?format=csv` escapes dangerous leading characters (`=cmd|'/C calc'!A0`, `+123`, `-123`, `@SUM`) with leading `'` and streams valid CSV (`text/csv`) and JSON (`application/json`).
   - `GET /api/v1/local/ws/queries` (and proxied `/api/v1/nodes/ns2/ws/queries`) streams filtered live `QueryEvent` frames matching `?domain=*.evil.test`, supports `{"paused":true/false}` control messages, and rejects cross-origin `Origin: https://evil.example` with `403`.
   - `POST /api/v1/cluster/telemetry/quick-action` adds a domain to `custom_blocklist` / `whitelist`, increments `target_policy_version`, keeps `ns1`/`ns2` in `pending_sync` (imperative sync preserved!), and returns `403` for `viewer`.
   - `GET /api/v1/cluster/alerts`, `POST /api/v1/local/alerts/ack/{id}` (and cluster ack fan-out), `POST /api/v1/cluster/alerts/test-webhook`, plus `503` guard when `TelemetryServices` is nil on alert evaluator/stream endpoints while store-backed metrics/rollups work cleanly.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/api/...`
Expected: FAIL with missing handlers/routes.

- [ ] **Step 3: Implement `internal/api/telemetry_handlers.go`, `internal/api/alerts_handlers.go`, and wire `internal/api/server.go`**

Ensure `checkWebSocketOrigin(r)` guards `/api/v1/local/ws/queries`, handle `POST /api/v1/cluster/telemetry/quick-action` safely under `s.policyMu`, reuse `s.peerTransport` / `callPeerJSON` cleanly, and prevent unbounded memory buffering on CSV export (stream chunks / bounded row limit with cursor/offset).

- [ ] **Step 4: Run tests & quality gates to verify GREEN**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -count=1 -race -v ./internal/api/... && go vet ./internal/api/...`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add internal/api/
git commit -m "feat(api): add Accessed Domains Explorer, live WS query stream, CSV export, and alerts endpoints"
```

---

### Task 8: Config Extensions, Syncer Canonical Keys, `cmd/deka-dns` Integration & Full Telemetry E2E

**Files:**
- Modify: `internal/config/config.go`, `internal/config/config_test.go`
- Modify: `internal/syncer/syncer.go`, `internal/syncer/syncer_test.go`
- Modify: `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go`

**Interfaces:**
- Consumes: `internal/telemetry.*`, `internal/alerts.*`, `internal/api.TelemetryServices`
- Produces:
  - `internal/config.Config` telemetry/metrics/alerts fields with backward-compatible defaults (`TelemetryMode: "adaptive"`, `TelemetryRawMaxPerSec: 250`, `TelemetryRetentionHours: 24`, `TelemetryMaxDBBytes: 2<<30`, `MetricsInterval: 5*time.Second`, `AlertEvalInterval: 10*time.Second`).
  - `internal/syncer`: canonical keys `KeyTelemetryConfig = "telemetry_config"`, `KeyAlertRules = "alert_rules"`, `KeyWebhooks = "webhooks"` handled cleanly in `loadPolicyInput` (and live telemetry sampler config update on `ApplyLocalNow` when a `SamplerUpdater` callback/hook is attached, without breaking existing `NewCoordinator` signature!).
  - `cmd/deka-dns/main.go`: wires `Aggregator`, `Sampler`, `QueryWriter`, `StreamHub`, `Collector`, `Pipeline`, `Evaluator`, `HTTPWebhookDispatcher`, sets `srv.SetTelemetryServices(...)`, starts background loops under `hbCtx`, and cleanly flushes/joins on `Shutdown()`.

- [ ] **Step 1: Write failing tests in `cmd/deka-dns/main_test.go` and `internal/config/config_test.go` / `internal/syncer/syncer_test.go`**

Test:
1. Default telemetry/metrics/alert config values & validation (`TelemetryRawMaxPerSec > 0`, `TelemetryRetentionHours` bounds `1..168` when specified, etc.).
2. `syncer.ApplyLocalNow` recognizes `telemetry_config`, `alert_rules`, and `webhooks` canonical policy keys cleanly without breaking `active-edge.bin` compilation.
3. Full CLI/server E2E in `cmd/deka-dns/main_test.go`: start node wired with a mock `deka-edge` Unix socket emitting live `QueryEvent` records + `STATS`, wait for pipeline drain/collect, verify `GET /api/v1/cluster/telemetry/summary` & `/domains` & `/export?format=csv`, live `GET /api/v1/local/ws/queries` frame delivery, alert webhook firing on condition, and clean `Shutdown()`.

- [ ] **Step 2: Run tests to verify RED**

Run: `export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH" && go test -v ./internal/config/... ./internal/syncer/... ./cmd/deka-dns/...`
Expected: FAIL with missing config fields / canonical keys / wiring.

- [ ] **Step 3: Implement `internal/config/config.go`, `internal/syncer/syncer.go`, and `cmd/deka-dns/main.go`**

Keep `syncer.NewCoordinator` signature backward-compatible (expose e.g. `func (c *Coordinator) SetTelemetrySampler(s *telemetry.Sampler)` or lightweight interface callback), keep `api.NewServer` signature backward-compatible, and run full `go test -count=1 -race -v ./...`, `go vet ./...`, static `amd64`/`arm64` builds, and Rust `edge/` `fmt`/`clippy`/`cargo test`.

- [ ] **Step 4: Run full workspace verification gates (Go + Rust)**

```bash
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -count=1 -race -v ./...
go vet ./...
CGO_ENABLED=0 go build -o /tmp/deka-dns-amd64 ./cmd/deka-dns
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/deka-dns-arm64 ./cmd/deka-dns
/tmp/deka-dns-amd64 version
rm -f /tmp/deka-dns-amd64 /tmp/deka-dns-arm64
```
```bash
export RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo PATH="/home/dhedhy/.cargo/bin:$PATH"
(cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test)
```
Expected: All Go and Rust tests PASS, `go vet` and `cargo clippy` exit 0, and both static builds succeed.

- [ ] **Step 5: Commit**

```bash
git add internal/config/ internal/syncer/ cmd/deka-dns/
git commit -m "feat(telemetry,alerts,cli): wire ISP telemetry pipeline, sampler config, and alert evaluator"
```
