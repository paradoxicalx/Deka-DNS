# BIND9 Parity & Production Readiness Implementation Plan

> **For agentic workers:** Follow TDD strictly (failing test first -> implement -> verify all quality gates). Do not re-introduce BIND9 forward-zone hosting or multi-IP emergency listeners; each production Deka-DNS node operates on a single IP.

**Goal:** Close every functional and scale gap identified in [docs/BIND9_MIGRATION_INVENTORY.md](../../BIND9_MIGRATION_INVENTORY.md) so Deka-DNS matches 100% of the production BIND9 resolver's capabilities at 21M+ RPZ record scale.

**Architecture Scope:**
1. **Phase 1 — 21M–35M Record Streaming AXFR/IXFR & Snapshot Scale** (`internal/rpz/komdigi.go`, `internal/edge/snapshot.go`, `edge/src/snapshot.rs`, `internal/edge/ipc_client.go`, `internal/syncer/syncer.go`, `internal/api/dns_handlers.go`).
2. **Phase 2 — CNAME Chasing in `deka-edge` + SafeSearch Presets & Bulk Importer** (`edge/src/pipeline.rs`, Go RPZ/override API, `web/src/pages/RpzBlocklist.tsx`).
3. **Phase 3 — Optional Unbound Upstream Forwarders** (`internal/unbound/config.go`, node config API/store, `web/src/pages/NodeDetail.tsx`).
4. **Phase 4 — Full Verification & Single-IP Production Cutover**.

---

## Non-Goals (Explicitly Excluded)

- **No Multi-IP Listener Emulation:** Legacy `.169`/`.171`/`.172` multi-IP bindings on `eth0` were emergency handling and are excluded per product owner decision.
- **No BIND9 Forward Zone Hosting:** Preserves Deka-DNS Architecture Invariant #3 (Public Authoritative support remains strictly scoped to Reverse DNS `in-addr.arpa` / `ip6.arpa`).

---

## Phase 1: 21M–35M Record Streaming AXFR/IXFR & Snapshot Scale

### Why This Is Required
Live production `trustpositifkominfo` contains `20,955,638` CNAME records (`10,477,819` exact/root domains + `10,477,819` wildcard `*` entries, ~`1.8 GiB` zone file). Current Deka-DNS limits hit hard ceilings before ingestion finishes:
- `internal/rpz/komdigi.go`: `maxXFRRecords = 12_000_000`, `defaultXFRTimeout = 15 * time.Second`, `maxUncompressedBundleSize = 512 * 1024 * 1024`, `maxCompressedBundleSize = 256 * 1024 * 1024`.
- `transferZone` + `applyTransferRecords` in `internal/rpz/komdigi.go` currently buffer raw `[]dns.RR` structs in memory before normalizing and deduplicating.
- `internal/edge/snapshot.go` / `edge/src/snapshot.rs`: `MaxUncompressedPayloadLen` / `MAX_UNCOMPRESSED_PAYLOAD_LEN` capped at `512 MiB`; `MaxMetaLen` / `MAX_META_LEN` at `64 MiB`.
- `internal/edge/ipc_client.go`: `defaultIPCTimeout = 5 * time.Second` used by `ReloadSnapshot`, which can time out when `deka-edge` builds a 10M+ domain `SuffixTrie`.
- `internal/syncer/syncer.go` (`minBundleTransferTimeout = 60s`) and `internal/api/dns_handlers.go` (`syncBudget`) need larger headroom for huge snapshots.

### Tasks

#### 1.1 Streaming AXFR/IXFR Envelope Processing & Wildcard Coalescing
- **Files:**
  - Modify: `internal/rpz/komdigi.go`
  - Test: `internal/rpz/komdigi_test.go`
- **TDD Steps:**
  1. Write failing unit tests in `internal/rpz/komdigi_test.go`:
     - Stream synthetic AXFR envelopes containing interleaved `example.com.` and `*.example.com.` RPZ `CNAME` records, verifying streaming normalization coalesces exact+wildcard pairs cleanly (halving stored domain count while preserving wildcard semantics in `SuffixTrie`), and also handles `rpz-passthru.` without false blocking.
     - Test record limit above `12_000_000` (e.g. mocking/parameterizing `maxXFRRecords = 35_000_000` in config/constants and hitting limit cleanly at `max + 1`).
     - Test per-envelope read deadline reset vs dead-socket timeout so multi-minute 21M-record transfers succeed while stalled peers still abort cleanly.
  2. Run `go test -race ./internal/rpz/...` and confirm failure.
  3. Implement in `internal/rpz/komdigi.go`:
     - Increase `maxXFRRecords` to `35_000_000`.
     - Replace single fixed `defaultXFRTimeout = 15s` overall transfer cutoff with a generous overall transfer budget (e.g. `5 * time.Minute` configurable) plus per-envelope idle read timeout (`15–30s` refreshed per envelope).
     - Stream each AXFR/IXFR envelope directly into normalized deduplicated domain state (`transferZone` -> incremental processor) rather than retaining all `[]dns.RR` objects in RAM simultaneously.
     - Increase `maxUncompressedBundleSize` to `2 * 1024 * 1024 * 1024` (2 GiB) and `maxCompressedBundleSize` to `512 * 1024 * 1024` (512 MiB).
  4. Run `go test -race ./internal/rpz/...` and verify pass.

#### 1.2 Raise Snapshot Limits Consistently (Go + Rust) & Extend IPC Reload Timeout
- **Files:**
  - Modify: `internal/edge/snapshot.go`
  - Modify: `edge/src/snapshot.rs`
  - Modify: `internal/edge/ipc_client.go`
  - Modify: `internal/syncer/syncer.go`
  - Modify: `internal/api/dns_handlers.go`
  - Tests: Go snapshot/IPC tests + Rust `snapshot` unit tests
- **TDD Steps:**
  1. Write failing tests verifying:
     - Snapshot format constants match across Go (`MaxMetaLen`, `MaxUncompressedPayloadLen`) and Rust (`MAX_META_LEN`, `MAX_UNCOMPRESSED_PAYLOAD_LEN`) at `128 MiB` meta / `1.5 GiB` (`1536 * 1024 * 1024`) uncompressed payload.
     - `ReloadSnapshot` in `internal/edge/ipc_client.go` honors an extended reload timeout (e.g. `120 * time.Second` instead of `5s` `defaultIPCTimeout`) against a mock slow Unix socket responder without dropping early.
  2. Run Go and Cargo tests to verify failure.
  3. Update limits in `internal/edge/snapshot.go`, `edge/src/snapshot.rs`, `internal/edge/ipc_client.go`, `minBundleTransferTimeout` (`internal/syncer/syncer.go` -> `180 * time.Second` / scaled), and `syncBudget` (`internal/api/dns_handlers.go`).
  4. Benchmark `SuffixTrieBuilder` (`edge/src/trie.rs`) with 10.5M unique domains to verify build latency, RSS footprint, and lookup speed meet target SLA.
  5. Run full Go + Rust test suites for Phase 1.

---

## Phase 2: CNAME Chasing in `deka-edge` + SafeSearch Presets & Bulk Importer

### Why This Is Required
- Currently in `edge/src/pipeline.rs`, `build_override_response` (Local Overrides) and `synthesize_block_response` (`BlockAction::Cname`) return only the bare `CNAME` record for `A` or `AAAA` queries without chasing the target.
- Production BIND9 `forcesafesearch` applies `CNAME forcesafesearch.google.com.` across **386** Google domains (`google.*` + `www.google.*`) plus `*.reddit.com. CNAME rpz-passthru.`. Entering 386 rules manually in the UI is error-prone.

### Tasks

#### 2.1 CNAME Target Chasing in `deka-edge` Data Plane
- **Files:**
  - Modify: `edge/src/pipeline.rs`
  - Test: `edge/src/pipeline.rs` (unit + async pipeline tests)
- **TDD Steps:**
  1. Write failing tests in `edge/src/pipeline.rs`:
     - Query `A www.google.com` matching `LocalOverrideSpec { cname: Some("forcesafesearch.google.com.") }` returns `Answer = [CNAME forcesafesearch.google.com., A <resolved IP>]` when target resolves via L1 cache / mock upstream.
     - Query `AAAA www.google.com` when `forcesafesearch.google.com.` returns `NODATA` / IPv6 preserves clean `CNAME` + resolved/NODATA semantics without blocking or failing.
     - Query `CNAME www.google.com` returns `CNAME` directly without redundant chasing.
     - CNAME chasing guards against loops (max chase depth <= 4) and respects client ACL enforcement (Step 4 happens before Step 5/6, preserving Zero Open Resolver invariant).
  2. Run `cargo test` and verify failure.
  3. Implement internal CNAME chase helper used by `build_override_response` and `synthesize_block_response` (`BlockAction::Cname`) when `qtype` is `A` or `AAAA` (or `ANY`). Keep existing IPv4 Block Page anti-leak `NODATA` behavior (`AAAA`/`HTTPS`/`SVCB`) untouched.
  4. Run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.

#### 2.2 SafeSearch Presets & BIND9 RPZ Snippet Bulk Importer
- **Files:**
  - Modify: Go override/RPZ handler + store batch helper (check exact handler file during Phase 2 execution)
  - Modify: `web/src/pages/RpzBlocklist.tsx`
  - Tests: Go batch-import parser/handler tests + frontend `npm run typecheck && npm run build`
- **TDD Steps:**
  1. Write failing Go test for BIND9 RPZ text parser (`<domain> [IN] CNAME <target|rpz-passthru>.`): parses lines from `/etc/bind/forcesafesearch`, ignores comments/SOA/NS lines, separates `rpz-passthru` entries into whitelist allow candidates and CNAME targets into deduplicated local overrides.
  2. Implement batch import endpoint & preset templates:
     - **Google SafeSearch** (all 193 domains + `www.` variants -> `forcesafesearch.google.com.`)
     - **YouTube Restricted** (`www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`, `youtube.googleapis.com`, `www.youtube-nocookie.com` -> `restrict.youtube.com.`)
     - **Bing Strict** (`bing.com`, `www.bing.com` -> `strict.bing.com.`)
     - **DuckDuckGo Safe** (`duckduckgo.com` -> `safe.duckduckgo.com.`)
  3. Update `web/src/pages/RpzBlocklist.tsx` with preset quick-apply buttons and a Bulk Import modal (paste BIND RPZ snippet or `.zone` file), with `<HelpTip>` tooltips on all inputs.
  4. Verify `go test -race ./...`, `npm run typecheck`, and `npm run build`.

---

## Phase 3: Optional Unbound Upstream Forwarders

### Why This Is Required
Production BIND9 forwards recursion to `203.119.13.77` and `203.119.13.78` with `max-udp-size 2048`. Currently `internal/unbound/config.go` only renders root iterative recursion (`Config` struct / `RenderConfig` lack `Forwarders`).

### Tasks

#### 3.1 Extend `unbound.Config` & `RenderConfig`
- **Files:**
  - Modify: `internal/unbound/config.go`
  - Modify: `internal/unbound/config_test.go` (or add test file)
  - Modify: Node Unbound config persistence/API handlers + `web/src/pages/NodeDetail.tsx`
- **TDD Steps:**
  1. Write failing Go unit tests:
     - Empty `Forwarders` renders NO `forward-zone:` section (default pure root iterative recursion preserved).
     - Configured `Forwarders: ["203.119.13.77", "203.119.13.78"]` with `ForwardFirst: false` renders:
       ```yaml
       forward-zone:
         name: "."
         forward-addr: 203.119.13.77
         forward-addr: 203.119.13.78
       ```
     - Invalid IP/port entries in `Forwarders` return a validation error before writing config or reloading Unbound.
  2. Implement `Forwarders []string`, `ForwardFirst bool`, and optional `MaxUDPSize int` (`edns-buffer-size`) in `internal/unbound/config.go` + validation + template rendering.
  3. Expose forwarder fields in node settings API and `web/src/pages/NodeDetail.tsx` (with `<HelpTip>` explaining full iterative root recursion vs upstream forwarders).
  4. Verify `go test -race ./...`, `go vet ./...`, `npm run typecheck`, `npm run build`.

---

## Phase 4: Full Verification & Single-IP Production Cutover

### 4.1 Full Repository Quality Gates
Run after all implementation commits (before tagging release):
```bash
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build ./cmd/deka-dns

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test

cd web && npm run typecheck && npm run build
```

### 4.2 Staging Functional Verification Checklist
Using either `deka-lab.sh` or a staging single-IP Ubuntu 24.04 LXC node:
1. Apply ACLs (`192.168.0.0/16`, `172.16.0.0/12`, `10.0.0.0/8`, `127.0.0.1/32`, `103.180.196.0/23`, `::1/128`).
2. Import/verify `196.180.103.in-addr.arpa` (with 9 custom PTRs) and `197.180.103.in-addr.arpa` (`AA=1` queryable from any IP).
3. Sync 21M-record Komdigi RPZ (`103.154.123.130` / `139.255.196.202`) -> confirm zero timeout, clean IPC snapshot reload, and RAM stays healthy.
4. Verify DNS responses:
   - Unlisted IP -> `REFUSED`.
   - Allowed IP querying `google.com` -> `CNAME forcesafesearch.google.com.` + resolved `A` record.
   - Allowed IP querying `reddit.com` -> passthru allowed.
   - Allowed IP querying Trust+ blocked domain -> IPv4 Block Page IP (`A`), clean `NODATA` on `AAAA` / `HTTPS` / `SVCB`, Block Page displays `DEKA-Trust+` branding.
   - Any external IP querying `169.196.180.103.in-addr.arpa` `PTR` -> `ns1.deka.net.id.` with `AA=1`.

### 4.3 Production Cutover (Single-IP Strategy)
1. Deploy/update new single-IP Deka-DNS node(s) (`deka-update --version <new-tag>`).
2. Apply checklist from [docs/BIND9_MIGRATION_INVENTORY.md](../../BIND9_MIGRATION_INVENTORY.md) Section 6.
3. Verify all queries on new node IP before switching customer DNS / anycast / router announcement from `103.180.196.169`.
