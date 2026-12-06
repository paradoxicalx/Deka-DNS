# Deka-DNS Milestone 2: Rust DNS Data Plane (`deka-edge`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the standalone, zero-GC Rust DNS data plane (`deka-edge`) listening on UDP/TCP `:53`, implementing the deterministic 9-step ISP DNS pipeline (Ingress RRL/Anti-DDoS, Public Authoritative Reverse DNS `AA=1` with Auto-PTR templates, IPv4/IPv6 CIDR subnet policies, compact Reverse-Label Suffix Trie for 3M+ RPZ domains with `arc-swap` hot-reload, IPv6/`HTTPS`/`SVCB` anti-leak, profile-partitioned L1 hot cache with `serve-stale`, Unbound `127.0.0.1:5353` UDP+TCP fallback, non-blocking RAM telemetry ring, and `0600` Unix socket IPC at `/run/deka-dns/edge.sock`).

**Architecture:** `deka-edge` lives in a dedicated Rust crate under `edge/` (Edition `2024`, pure-Rust runtime dependencies for frictionless `linux/amd64` and `linux/arm64` builds) and runs independently from `deka-dns` (`systemd` isolation). On startup, `deka-edge` loads `/var/lib/deka-dns/snapshots/active-edge.bin` (`DEKASNAP` cross-language binary format verified via SHA-256 and decompressed via streaming `ruzstd`) directly into an immutable `Arc<CompiledSnapshot>` managed by `arc-swap::ArcSwap`. Live policy updates arrive via NDJSON commands over `/run/deka-dns/edge.sock`, compiling off the hot path and swapping atomically in `< 1 ms` with zero dropped DNS packets, while DNS query telemetry flows through a bounded non-blocking ring buffer that never stalls packet processing.

**Tech Stack:** Rust `1.99+` (Edition `2024`), `tokio` `1`, `hickory-proto` `0.26`, `arc-swap` `1`, `ipnet` `2`, `sha2` `0.11`, `hex` `0.4`, `serde` `1`, `serde_json` `1`, `ruzstd` `0.9` (pure-Rust zstd decoder), `ahash` `0.8`, `clap` `4`, `tracing` `0.1`, `tracing-subscriber` `0.3` (plus `zstd` `0.14` in `[dev-dependencies]` for snapshot compression tests).

**Spec:** [docs/superpowers/specs/2026-12-05-deka-dns-design.md](../specs/2026-12-05-deka-dns-design.md)

### Milestone Roadmap (5 Independent Plans)
1. **Plan 1 (Complete):** Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)
2. **Plan 2 (this document):** Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)
3. **Plan 3:** Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)
4. **Plan 4:** ISP-Scale Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)
5. **Plan 5:** Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)

## Global Constraints

- **Workspace & Toolchain:** Project root `/home/dhedhy/Project/Deka-DNS`; Rust crate at `edge/`; Rust `1.99.1` (`RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo`, `/home/dhedhy/.cargo/bin`). Every task must pass `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` from `edge/`.
- **Zero Open Resolver:** External/unlisted IPs must ALWAYS receive `REFUSED` for recursive queries. Only explicitly configured Public Authoritative Reverse DNS zones (`*.in-addr.arpa.` / `*.ip6.arpa.`) answer `any` source IP with `AA=1`.
- **Zero Downtime & Cold-Start Autonomy:** `deka-edge` loads `/var/lib/deka-dns/snapshots/active-edge.bin` on startup without waiting for `deka-dns`, and hot-swaps snapshots via `arc-swap` (`< 1 ms`, zero dropped packets). If no snapshot file exists yet on first boot, `deka-edge` starts with a safe empty default snapshot (refuses all unknown recursive queries).
- **IPv6 & `HTTPS`/`SVCB` Anti-Leak on Blocked Domains:** When a domain is blocked with IPv4 Block Page redirect and no IPv6 Block Page IP is configured, `deka-edge` MUST return clean `NODATA` (`NOERROR` with 0 answers) for `AAAA`, `HTTPS` (type 65), and `SVCB` (type 64) queries.
- **Non-Blocking Hot Path & Memory Target:** DNS packet handling MUST NEVER block on telemetry, IPC, or disk I/O. The Reverse-Label Suffix Trie must use a compact flat arena capable of holding 3,000,000+ domains within ~80–150 MB RAM.
- **IPC Socket Permissions:** Unix domain socket `/run/deka-dns/edge.sock` MUST live inside a `0700` directory with `0600` socket file permissions.
- **Strict Commit Attribution:** Every git commit MUST use only the repository owner's configured git identity; NEVER include any AI agent or other person as Author, Committer, or `Co-Authored-By` trailer.

## Review Focus

1. **IPv6 & `HTTPS`/`SVCB` anti-leak on blocked domains:** When a domain is blocked with IPv4 Block Page redirect (`103.180.196.169`) and `block_ipv6 = None`, queries for `AAAA`, `HTTPS` (65), and `SVCB` (64) must return clean `NOERROR` with 0 answers (never forward to Unbound and never return `NXDOMAIN`). *(Pinned in Task 6 & Task 8)*
2. **L1 Cache cross-profile isolation (`pppoe` vs `noc-bypass`):** Caching an answer for a `noc-bypass` client must NEVER serve an unblocked IP to a `pppoe` client for a blocked domain, and a blocked/filtered answer must NEVER bleed into a `bypass` client's cache lookup. *(Pinned in Task 5 & Task 6)*
3. **Suffix Trie label-boundary precision & Zero Open Resolver alongside Public Reverse DNS:** Blocking `bad.com` must match `bad.com` and `SUB.BAD.COM.` while NOT matching `notbad.com` or `bad.com.evil.org`; an unlisted external IP must receive `REFUSED` for `google.com` while receiving `AA=1` `PTR` for `169.196.180.103.in-addr.arpa.`. *(Pinned in Task 2, Task 4, Task 6 & Task 8)*
4. **Corrupt snapshot hot-swap rollback safety & cold-start autonomy:** Sending `RELOAD_SNAPSHOT` with a corrupted SHA-256 or truncated `zstd` file over `/run/deka-dns/edge.sock` must return `ok: false` and preserve the previous active snapshot untouched with zero dropped queries; restarting `deka-edge` with an existing `active-edge.bin` must answer immediately without `deka-dns`. *(Pinned in Task 1, Task 7 & Task 8)*
5. **Non-blocking telemetry overflow & UDP→TCP `TC=1` upstream fallback:** Overflowing `TelemetryRing` must never block or panic and must increment `dropped_events` accurately; an Unbound UDP response with `TC=1` must transparently retry over TCP and return the complete answer to the client. *(Pinned in Task 5, Task 6 & Task 8)*

---

## File Map

- Modify: `.gitignore`, `Makefile` — Ignore `edge/target/`; add `build-edge`, `test-edge`, `lint-edge` targets.
- Create: `edge/Cargo.toml`, `edge/src/lib.rs` — Rust crate manifest and library exports.
- Create: `edge/src/snapshot.rs` — Cross-language `DEKASNAP` v1 binary snapshot format (64-byte header, SHA-256 verification, optional `ruzstd` streaming decompression, metadata JSON + streaming RPZ domain lines).
- Create: `edge/src/trie.rs` — Compact flat-arena Reverse-Label Suffix Trie (`SuffixTrieBuilder` → frozen `SuffixTrie`) for 3M+ domains in RAM.
- Create: `edge/src/policy.rs` — IPv4 (`u32`) & IPv6 (`u128`) CIDR longest-prefix-match radix tree (`PolicyTable`).
- Create: `edge/src/rrl.rs` — 64-shard token-bucket Ingress RRL / Anti-DDoS limiter per IP & `/24` IPv4 / `/56` IPv6 prefix with UDP `TC=1` slip.
- Create: `edge/src/reverse.rs` — Public Authoritative Reverse DNS (`in-addr.arpa.` / `ip6.arpa.`) engine (`AA=1`, `SOA`, `NS`+glue, per-IP `PTR` overrides, Auto-PTR templates, `NXDOMAIN`/`NODATA`+`SOA`).
- Create: `edge/src/cache.rs` — 64-shard profile-partitioned L1 hot cache with TTL countdown, bounded eviction, `flush()`, and `serve-stale`.
- Create: `edge/src/telemetry.rs` — Bounded non-blocking `TelemetryRing` (`try_push`, `drain`, `dropped_events`) and atomic `EdgeStats`.
- Create: `edge/src/upstream.rs` — Local Unbound (`127.0.0.1:5353`) UDP client with automatic TCP fallback on `TC=1` and query ID mapping.
- Create: `edge/src/pipeline.rs` — `CompiledSnapshot`, `EdgeRuntime` (`ArcSwap<CompiledSnapshot>`), and deterministic 9-step DNS packet processor.
- Create: `edge/src/ipc.rs` — `0700`/`0600` Unix domain socket NDJSON RPC server (`PING`, `STATS`, `RELOAD_SNAPSHOT`, `FLUSH_CACHE`, `DRAIN_TELEMETRY`).
- Create: `edge/src/server.rs`, `edge/src/main.rs` — Async UDP & RFC 1035 TCP DNS server, CLI flags (`clap`), cold-start snapshot loading, and graceful shutdown.
- Create: `edge/tests/e2e_dns.rs` — Full end-to-end integration test suite exercising UDP/TCP, mock Unbound, Unix socket hot-swap, Reverse DNS, RPZ anti-leak, RRL, and telemetry drain.

---

### Task 1: Rust Crate Bootstrap (`edge/`) & Cross-Language `DEKASNAP` Binary Snapshot Format

**Files:**
- Modify: `.gitignore`
- Modify: `Makefile`
- Create: `edge/Cargo.toml`
- Create: `edge/src/lib.rs`
- Create: `edge/src/snapshot.rs`

**Interfaces:**
- Consumes: none (first Milestone 2 task)
- Produces:
  - Binary format `DEKASNAP` v1 (shared with Plan 3 Go Snapshot Compiler):
    - Fixed 64-byte big-endian header:
      - `magic`: `[u8; 8]` = `b"DEKASNAP"`
      - `format_version`: `u16` = `1`
      - `flags`: `u16` (`FLAG_ZSTD = 0x0001`, `0` = uncompressed)
      - `snapshot_version`: `u64`
      - `komdigi_serial`: `u32`
      - `created_at`: `u64` (Unix seconds)
      - `payload_len`: `u32` (byte length of payload immediately following the 64-byte header)
      - `payload_sha256`: `[u8; 32]` (SHA-256 over the exact `payload_len` payload bytes on disk, verified BEFORE decompression)
    - Payload (uncompressed or zstd-compressed):
      - `meta_len`: `u32` (big-endian)
      - `meta_json`: `[u8; meta_len]` (UTF-8 JSON serialized `SnapshotMeta`)
      - `rpz_count`: `u32` (big-endian)
      - `rpz_lines`: newline-delimited (`\n`) normalized lowercase ASCII domain names (streamed line-by-line without intermediate `Vec<String>` allocation on read)
  - `mod snapshot`:
    - `pub const SNAPSHOT_MAGIC: [u8; 8] = *b"DEKASNAP";`
    - `pub const SNAPSHOT_FORMAT_VERSION: u16 = 1;`
    - `pub const FLAG_ZSTD: u16 = 0x0001;`
    - `pub struct SnapshotHeader { pub format_version: u16, pub flags: u16, pub snapshot_version: u64, pub komdigi_serial: u32, pub created_at: u64, pub payload_len: u32, pub payload_sha256: [u8; 32] }`
    - `pub enum BlockAction { BlockPageRedirect, NxDomain, NoData, Cname(String) }`
    - `pub struct RrlConfig { pub enabled: bool, pub per_ip_qps: u32, pub per_prefix_qps: u32, pub burst: u32, pub slip_ratio: u32, pub ipv4_prefix_len: u8, pub ipv6_prefix_len: u8 }`
    - `pub struct SoaSpec { pub mname: String, pub rname: String, pub serial: u32, pub refresh: u32, pub retry: u32, pub expire: u32, pub minimum: u32 }`
    - `pub struct GlueSpec { pub name: String, pub ipv4: Vec<String>, pub ipv6: Vec<String> }`
    - `pub struct ReverseZoneSpec { pub zone: String, pub ttl: u32, pub soa: SoaSpec, pub ns_records: Vec<String>, pub glue: Vec<GlueSpec>, pub auto_ptr_template: Option<String>, pub overrides: HashMap<String, String> }`
    - `pub struct SubnetPolicySpec { pub cidr: String, pub group_name: String, pub policy_profile: u16, pub allow_recursion: bool, pub filtering_enabled: bool, pub block_action: BlockAction, pub block_ipv4: Option<String>, pub block_ipv6: Option<String>, pub whitelist_domains: Vec<String> }`
    - `pub struct LocalOverrideSpec { pub name: String, pub ttl: u32, pub a: Vec<String>, pub aaaa: Vec<String>, pub cname: Option<String>, pub txt: Vec<String> }`
    - `pub struct CustomBlockRuleSpec { pub domain: String, pub action: Option<BlockAction> }`
    - `pub struct SnapshotMeta { pub rrl: RrlConfig, pub reverse_zones: Vec<ReverseZoneSpec>, pub subnet_policies: Vec<SubnetPolicySpec>, pub local_overrides: Vec<LocalOverrideSpec>, pub whitelist_domains: Vec<String>, pub custom_blocklist: Vec<CustomBlockRuleSpec>, pub default_block_ipv4: Option<String>, pub default_block_ipv6: Option<String>, pub block_ttl: u32 }`
    - `pub enum SnapshotError { Io(std::io::Error), InvalidMagic, UnsupportedVersion(u16), ChecksumMismatch, TruncatedPayload, Decompress(String), InvalidMeta(String), InvalidFormat(String) }`
    - `pub fn encode_payload(meta: &SnapshotMeta, rpz_domains: &[&str]) -> Result<Vec<u8>, SnapshotError>`
    - `pub fn wrap_payload_bytes(snapshot_version: u64, komdigi_serial: u32, created_at: u64, flags: u16, payload_bytes: &[u8]) -> Vec<u8>`
    - `pub fn write_uncompressed_snapshot<W: Write>(writer: W, snapshot_version: u64, komdigi_serial: u32, created_at: u64, meta: &SnapshotMeta, rpz_domains: &[&str]) -> Result<SnapshotHeader, SnapshotError>`
    - `pub fn decode_snapshot_reader<R: Read, F: FnMut(&str)>(reader: R, on_rpz_domain: F) -> Result<(SnapshotHeader, SnapshotMeta, usize), SnapshotError>`
    - `pub fn load_snapshot_file<F: FnMut(&str)>(path: &Path, on_rpz_domain: F) -> Result<(SnapshotHeader, SnapshotMeta, usize), SnapshotError>`

- [ ] **Step 1: Update `.gitignore`, `Makefile`, and scaffold `edge/Cargo.toml` & `edge/src/lib.rs`**

Add `edge/target/` to `.gitignore`. Add `build-edge`, `test-edge`, and `lint-edge` targets to `Makefile` running `cargo build --release`, `cargo test`, and `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings` inside `edge/`.
Create `edge/Cargo.toml` (`name = "deka-edge"`, `version = "0.1.0"`, `edition = "2024"`) with the dependencies listed in Tech Stack (`zstd = "0.14"` strictly under `[dev-dependencies]`, `ruzstd = "0.9"` under `[dependencies]`).

- [ ] **Step 2: Write failing unit tests in `edge/src/snapshot.rs` (`#[cfg(test)] mod tests`)**

Pin **Review Focus #4** (corrupt SHA-256 and truncated zstd rejection) plus round-trip for both uncompressed (`flags = 0`) and zstd-compressed (`flags = FLAG_ZSTD`) snapshots:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> SnapshotMeta {
        SnapshotMeta {
            default_block_ipv4: Some("103.180.196.169".to_string()),
            default_block_ipv6: None,
            block_ttl: 60,
            ..SnapshotMeta::default()
        }
    }

    #[test]
    fn round_trip_uncompressed_and_zstd_snapshots() {
        let meta = sample_meta();
        let domains = ["judi.test", "phishing.example", "malware.id"];

        // Uncompressed round-trip
        let mut raw = Vec::new();
        let hdr = write_uncompressed_snapshot(&mut raw, 7, 2026120501, 1_765_000_000, &meta, &domains)
            .expect("encode uncompressed");
        assert_eq!(hdr.format_version, SNAPSHOT_FORMAT_VERSION);
        assert_eq!(hdr.flags, 0);

        let mut got_domains = Vec::new();
        let (decoded_hdr, decoded_meta, count) =
            decode_snapshot_reader(raw.as_slice(), |d| got_domains.push(d.to_string()))
                .expect("decode uncompressed");
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(decoded_meta.default_block_ipv4.as_deref(), Some("103.180.196.169"));
        assert_eq!(count, 3);
        assert_eq!(got_domains, domains);

        // Zstd compressed round-trip (uses dev-dependency zstd encoder -> production ruzstd decoder)
        let payload = encode_payload(&meta, &domains).expect("encode payload");
        let compressed = zstd::stream::encode_all(payload.as_slice(), 3).expect("zstd compress");
        let zstd_bytes = wrap_payload_bytes(8, 2026120502, 1_765_000_100, FLAG_ZSTD, &compressed);

        let mut zstd_domains = Vec::new();
        let (zhdr, _, zcount) =
            decode_snapshot_reader(zstd_bytes.as_slice(), |d| zstd_domains.push(d.to_string()))
                .expect("decode zstd");
        assert_eq!(zhdr.flags, FLAG_ZSTD);
        assert_eq!(zhdr.snapshot_version, 8);
        assert_eq!(zcount, 3);
        assert_eq!(zstd_domains, domains);
    }

    #[test]
    fn rejects_corrupt_checksum_and_truncated_zstd() {
        let meta = sample_meta();
        let mut raw = Vec::new();
        write_uncompressed_snapshot(&mut raw, 1, 100, 1_700_000_000, &meta, &["bad.test"]).unwrap();

        // Flip 1 byte in payload -> ChecksumMismatch
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            decode_snapshot_reader(tampered.as_slice(), |_| {}),
            Err(SnapshotError::ChecksumMismatch)
        ));

        // Corrupt zstd bytes with valid outer SHA-256 -> Decompress error
        let bad_zstd = wrap_payload_bytes(2, 101, 1_700_000_001, FLAG_ZSTD, &[0x28, 0xb5, 0x2f, 0xfd, 0x00]);
        assert!(matches!(
            decode_snapshot_reader(bad_zstd.as_slice(), |_| {}),
            Err(SnapshotError::Decompress(_)) | Err(SnapshotError::TruncatedPayload)
        ));
    }
}
```

- [ ] **Step 3: Run tests to verify RED**

Run (from `edge/` with Rust `PATH`):
```bash
cargo test snapshot
```
Expected: FAIL with undefined functions/structs.

- [ ] **Step 4: Implement `edge/src/snapshot.rs` and export in `edge/src/lib.rs`**

Implement the 64-byte big-endian header encoder/decoder, SHA-256 verification before decompression, `ruzstd::decoding::StreamingDecoder` for `FLAG_ZSTD`, `BufReader::read_line` streaming of `rpz_count` lines (rejecting oversized `meta_len > 64 MiB` and count mismatches), and `load_snapshot_file`.

- [ ] **Step 5: Verify GREEN and Rust quality gates**

Run (from `edge/`):
```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
```
Expected: PASS with 0 warnings.

- [ ] **Step 6: Commit**

```bash
git add .gitignore Makefile edge/Cargo.toml edge/Cargo.lock edge/src/lib.rs edge/src/snapshot.rs
git commit -m "feat(edge): bootstrap Rust crate and DEKASNAP v1 binary snapshot format"
```

---

### Task 2: Compact Reverse-Label Suffix Trie (`edge/src/trie.rs`)

**Files:**
- Create: `edge/src/trie.rs`
- Modify: `edge/src/lib.rs` (export `pub mod trie;`)

**Interfaces:**
- Consumes: `ahash::AHashMap`
- Produces:
  - `mod trie`:
    - `pub const NO_RULE: u32 = u32::MAX;`
    - `pub struct SuffixTrie` (immutable, flat-arena `Vec<TrieNode>` + sorted `Vec<TrieEdge>` + interned label table)
    - `pub struct SuffixTrieBuilder`
    - `impl SuffixTrieBuilder`:
      - `pub fn new() -> Self`
      - `pub fn insert(&mut self, domain: &str, rule_id: u32)` (normalizes lowercase ASCII, strips leading `*.` and trailing `.`; ignores empty/invalid labels)
      - `pub fn build(self) -> SuffixTrie`
    - `impl SuffixTrie`:
      - `pub fn empty() -> Self`
      - `pub fn len(&self) -> usize` (number of inserted domain entries)
      - `pub fn is_empty(&self) -> bool`
      - `pub fn lookup(&self, qname: &str) -> Option<u32>` (returns the deepest matching suffix rule, e.g., `sub.bad.com` overrides `bad.com`, and `a.b.bad.com` matches `bad.com`)
    - `pub fn normalize_domain(raw: &str) -> Option<String>` (strips trailing `.`, lowercases ASCII, rejects empty/double-dot)

- [ ] **Step 1: Write failing unit tests in `edge/src/trie.rs`**

Pin **Review Focus #3** (exact match, deep subdomain match, case-insensitivity, leading `*.` wildcard normalization, deepest-rule precedence, and strict rejection of partial-label overlaps like `notbad.com` or `bad.com.evil.org`) plus a 100,000-domain build & lookup sanity test:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching_label_boundaries_and_precedence() {
        let mut b = SuffixTrieBuilder::new();
        b.insert("bad.com", 1);
        b.insert("*.gambling.id.", 2);
        b.insert("special.bad.com", 3);
        let trie = b.build();

        assert_eq!(trie.len(), 3);
        assert_eq!(trie.lookup("bad.com"), Some(1));
        assert_eq!(trie.lookup("BAD.COM."), Some(1));
        assert_eq!(trie.lookup("a.b.bad.com."), Some(1));
        assert_eq!(trie.lookup("special.bad.com"), Some(3));
        assert_eq!(trie.lookup("sub.special.bad.com"), Some(3));
        assert_eq!(trie.lookup("www.gambling.id"), Some(2));
        assert_eq!(trie.lookup("gambling.id"), Some(2));

        // Partial label overlaps MUST NOT match
        assert_eq!(trie.lookup("notbad.com"), None);
        assert_eq!(trie.lookup("bad.com.evil.org"), None);
        assert_eq!(trie.lookup("com"), None);
        assert_eq!(trie.lookup(""), None);
    }

    #[test]
    fn scales_cleanly_to_100k_domains() {
        let mut b = SuffixTrieBuilder::new();
        for i in 0..100_000u32 {
            b.insert(&format!("domain-{i}.rpz-test.id"), i);
        }
        let trie = b.build();
        assert_eq!(trie.len(), 100_000);
        assert_eq!(trie.lookup("www.domain-42424.rpz-test.id."), Some(42424));
        assert_eq!(trie.lookup("www.domain-999999.rpz-test.id"), None);
    }
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test trie`
Expected: FAIL with missing module/types.

- [ ] **Step 3: Implement flat-arena `SuffixTrieBuilder` and `SuffixTrie` in `edge/src/trie.rs`**

Implementation approach:
- Intern unique lowercase byte labels (`Box<[u8]>` → `u32` ID) via `AHashMap<Box<[u8]>, u32>` so repeated labels (`com`, `id`, `co`, `www`, `net`) are stored once in RAM.
- Build an intermediate dynamic node vec during `insert`, walking labels right-to-left (`rsplit('.')`).
- In `build(self)`: flatten into CSR-style `nodes: Vec<TrieNode>` (`edge_start: u32, edge_len: u32, rule_id: u32` — 12 bytes) and `edges: Vec<TrieEdge>` (`label_id: u32, child: u32` — 8 bytes, sorted by `label_id` per node for `binary_search_by_key`).
- In `lookup(&self, qname: &str)`: zero heap allocations on hot path — walk byte slices right-to-left using stack-allocated ASCII lowercase buffer (`[u8; 63]` per DNS label, RFC 1035 max label length), returning the deepest `rule_id != NO_RULE`.

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/trie.rs
git commit -m "feat(edge): add compact flat-arena reverse-label suffix trie"
```

---

### Task 3: IPv4/IPv6 CIDR Policy Radix Tree (`edge/src/policy.rs`) & Sharded Ingress RRL (`edge/src/rrl.rs`)

**Files:**
- Create: `edge/src/policy.rs`
- Create: `edge/src/rrl.rs`
- Modify: `edge/src/lib.rs` (export `pub mod policy; pub mod rrl;`)

**Interfaces:**
- Consumes: `ipnet::IpNet`, `crate::snapshot::{BlockAction, RrlConfig, SubnetPolicySpec}`, `crate::trie::SuffixTrie`
- Produces:
  - `mod policy`:
    - `pub struct CompiledSubnetPolicy { pub group_name: String, pub policy_profile: u16, pub allow_recursion: bool, pub filtering_enabled: bool, pub block_action: BlockAction, pub block_ipv4: Option<Ipv4Addr>, pub block_ipv6: Option<Ipv6Addr>, pub whitelist: SuffixTrie }`
    - `pub struct PolicyTable`
    - `impl PolicyTable`:
      - `pub fn empty() -> Self`
      - `pub fn compile(specs: &[SubnetPolicySpec]) -> Result<Self, String>`
      - `pub fn lookup(&self, ip: IpAddr) -> Option<&CompiledSubnetPolicy>` (longest-prefix match across IPv4 & IPv6; maps IPv4-mapped IPv6 `::ffff:a.b.c.d` to IPv4 before lookup!)
  - `mod rrl`:
    - `pub enum RrlDecision { Allow, SlipTruncate, Drop }`
    - `pub struct RrlLimiter`
    - `impl RrlLimiter`:
      - `pub fn new(config: RrlConfig) -> Self`
      - `pub fn update_config(&self, config: RrlConfig)` (updates config atomically/safely on snapshot reload)
      - `pub fn check(&self, client_ip: IpAddr, is_tcp: bool, now: Instant) -> RrlDecision`

- [ ] **Step 1: Write failing unit tests in `edge/src/policy.rs` and `edge/src/rrl.rs`**

Test CIDR longest-prefix match (e.g., `192.168.88.0/24` PPPoE vs more specific `192.168.88.10/32` NOC bypass, IPv6 `/48` vs `/64`, IPv4-mapped IPv6 `::ffff:192.168.88.5`, and unlisted public IP returning `None`) and RRL burst/refill/prefix-bucket/`SlipTruncate` vs `Drop` vs TCP bypass:

```rust
// In edge/src/policy.rs #[cfg(test)]
#[test]
fn longest_prefix_match_v4_v6_and_unlisted_refused() {
    let specs = vec![
        SubnetPolicySpec {
            cidr: "192.168.88.0/24".into(),
            group_name: "pppoe-pelanggan".into(),
            policy_profile: 1,
            allow_recursion: true,
            filtering_enabled: true,
            block_action: BlockAction::BlockPageRedirect,
            block_ipv4: Some("103.180.196.169".into()),
            block_ipv6: None,
            whitelist_domains: vec![],
        },
        SubnetPolicySpec {
            cidr: "192.168.88.10/32".into(),
            group_name: "noc-bypass".into(),
            policy_profile: 2,
            allow_recursion: true,
            filtering_enabled: false,
            block_action: BlockAction::BlockPageRedirect,
            block_ipv4: None,
            block_ipv6: None,
            whitelist_domains: vec![],
        },
        SubnetPolicySpec {
            cidr: "2400:1234::/48".into(),
            group_name: "isp-v6".into(),
            policy_profile: 1,
            allow_recursion: true,
            filtering_enabled: true,
            block_action: BlockAction::BlockPageRedirect,
            block_ipv4: None,
            block_ipv6: None,
            whitelist_domains: vec![],
        },
    ];
    let table = PolicyTable::compile(&specs).unwrap();
    assert_eq!(table.lookup("192.168.88.55".parse().unwrap()).unwrap().group_name, "pppoe-pelanggan");
    assert_eq!(table.lookup("192.168.88.10".parse().unwrap()).unwrap().group_name, "noc-bypass");
    assert_eq!(table.lookup("::ffff:192.168.88.55".parse().unwrap()).unwrap().group_name, "pppoe-pelanggan");
    assert_eq!(table.lookup("2400:1234::1".parse().unwrap()).unwrap().group_name, "isp-v6");
    assert!(table.lookup("8.8.8.8".parse().unwrap()).is_none());
}
```

And in `edge/src/rrl.rs`:
```rust
#[test]
fn token_bucket_enforces_ip_prefix_limits_and_slip_ratio() {
    let limiter = RrlLimiter::new(RrlConfig {
        enabled: true,
        per_ip_qps: 2,
        per_prefix_qps: 100,
        burst: 2,
        slip_ratio: 2,
        ipv4_prefix_len: 24,
        ipv6_prefix_len: 56,
    });
    let t0 = Instant::now();
    let ip: IpAddr = "192.168.88.20".parse().unwrap();
    assert_eq!(limiter.check(ip, false, t0), RrlDecision::Allow);
    assert_eq!(limiter.check(ip, false, t0), RrlDecision::Allow);
    // Exhausted burst: slip_ratio = 2 -> alternates Drop / SlipTruncate
    let d3 = limiter.check(ip, false, t0);
    let d4 = limiter.check(ip, false, t0);
    assert!(matches!((d3, d4), (RrlDecision::Drop, RrlDecision::SlipTruncate) | (RrlDecision::SlipTruncate, RrlDecision::Drop)));
    // TCP never receives UDP SlipTruncate
    assert_ne!(limiter.check(ip, true, t0), RrlDecision::SlipTruncate);
    // After 1 second refill -> Allow again
    assert_eq!(limiter.check(ip, false, t0 + Duration::from_secs(1)), RrlDecision::Allow);
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test policy && cargo test rrl`
Expected: FAIL with missing modules.

- [ ] **Step 3: Implement `edge/src/policy.rs` and `edge/src/rrl.rs`**

- `policy.rs`: Implement binary bitwise radix trees for IPv4 (`u32`, max depth 32) and IPv6 (`u128`, max depth 128) storing `Option<usize>` index into `Vec<CompiledSubnetPolicy>`. Normalize IPv4-mapped IPv6 (`v6.to_ipv4_mapped()`) before lookup.
- `rrl.rs`: 64-shard `Mutex<AHashMap<BucketKey, TokenBucket>>` with bounded per-shard entry cap (e.g., 4096 entries/shard, evicting stale idle buckets on pressure so spoofed-IP DDoS cannot OOM the limiter). Mask IPv4 to `ipv4_prefix_len` (default 24) and IPv6 to `ipv6_prefix_len` (default 56). When `slip_ratio > 0` and `!is_tcp`, return `SlipTruncate` every `slip_ratio`-th rate-limited packet, else `Drop`.

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/policy.rs edge/src/rrl.rs
git commit -m "feat(edge): add CIDR policy radix tree and sharded ingress RRL limiter"
```

---

### Task 4: Public Authoritative Reverse DNS Engine (`edge/src/reverse.rs`)

**Files:**
- Create: `edge/src/reverse.rs`
- Modify: `edge/src/lib.rs` (export `pub mod reverse;`)

**Interfaces:**
- Consumes: `hickory_proto::op::{Message, Query, ResponseCode}`, `hickory_proto::rr::{Name, RData, Record, RecordType}`, `crate::snapshot::ReverseZoneSpec`
- Produces:
  - `mod reverse`:
    - `pub struct ReverseEngine`
    - `impl ReverseEngine`:
      - `pub fn empty() -> Self`
      - `pub fn compile(specs: &[ReverseZoneSpec]) -> Result<Self, String>`
      - `pub fn resolve(&self, query: &Query, req_id: u16, req_rd: bool) -> Option<Message>` (returns `Some(response)` with `authoritative = true` whenever `query.name()` falls inside any configured `in-addr.arpa.` or `ip6.arpa.` zone; returns `None` otherwise)

- [ ] **Step 1: Write failing unit tests in `edge/src/reverse.rs`**

Pin the product owner's real ISP reverse zone (`196.180.103.in-addr.arpa.` / AS149369 `deka.net.id`) and **Review Focus #3** (SOA, NS+glue, Auto-PTR template `{a}-{b}-{c}-{d}.as149369.deka.net.id.`, per-IP manual override, `NODATA`+`SOA` for `A` query on PTR name, `NXDOMAIN`+`SOA` when template is disabled, and IPv6 `ip6.arpa.` `{nibble}` template):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{GlueSpec, ReverseZoneSpec, SoaSpec};
    use std::collections::HashMap;

    fn deka_zone() -> ReverseZoneSpec {
        let mut overrides = HashMap::new();
        overrides.insert("103.180.196.10".into(), "mail.klien.co.id.".into());
        ReverseZoneSpec {
            zone: "196.180.103.in-addr.arpa.".into(),
            ttl: 3600,
            soa: SoaSpec {
                mname: "ns.deka.net.id.".into(),
                rname: "root.ns.deka.net.id.".into(),
                serial: 2026120501,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            ns_records: vec!["ns.deka.net.id.".into()],
            glue: vec![GlueSpec {
                name: "ns.deka.net.id.".into(),
                ipv4: vec!["103.180.196.169".into()],
                ipv6: vec![],
            }],
            auto_ptr_template: Some("{a}-{b}-{c}-{d}.as149369.deka.net.id.".into()),
            overrides,
        }
    }

    #[test]
    fn answers_authoritative_soa_ns_auto_ptr_override_and_nodata() {
        let engine = ReverseEngine::compile(&[deka_zone()]).unwrap();

        // Auto-PTR for 103.180.196.169
        let q = Query::query(Name::from_ascii("169.196.180.103.in-addr.arpa.").unwrap(), RecordType::PTR);
        let resp = engine.resolve(&q, 42, true).expect("must match reverse zone");
        assert!(resp.authoritative());
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(
            resp.answers()[0].data().to_string(),
            "103-180-196-169.as149369.deka.net.id."
        );

        // Per-IP override for 103.180.196.10
        let q_ov = Query::query(Name::from_ascii("10.196.180.103.in-addr.arpa.").unwrap(), RecordType::PTR);
        let resp_ov = engine.resolve(&q_ov, 43, false).unwrap();
        assert!(resp_ov.authoritative());
        assert_eq!(resp_ov.answers()[0].data().to_string(), "mail.klien.co.id.");

        // NS at zone apex includes glue A record
        let q_ns = Query::query(Name::from_ascii("196.180.103.in-addr.arpa.").unwrap(), RecordType::NS);
        let resp_ns = engine.resolve(&q_ns, 44, false).unwrap();
        assert!(resp_ns.authoritative());
        assert_eq!(resp_ns.answers().len(), 1);
        assert_eq!(resp_ns.additionals().len(), 1);

        // Non-PTR QTYPE on valid host -> NODATA + SOA in Authority
        let q_a = Query::query(Name::from_ascii("169.196.180.103.in-addr.arpa.").unwrap(), RecordType::A);
        let resp_a = engine.resolve(&q_a, 45, true).unwrap();
        assert!(resp_a.authoritative());
        assert_eq!(resp_a.response_code(), ResponseCode::NoError);
        assert!(resp_a.answers().is_empty());
        assert_eq!(resp_a.name_servers().len(), 1);

        // Non-reverse domain -> None
        let q_ext = Query::query(Name::from_ascii("google.com.").unwrap(), RecordType::A);
        assert!(engine.resolve(&q_ext, 46, true).is_none());
    }
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test reverse`
Expected: FAIL with missing module.

- [ ] **Step 3: Implement `edge/src/reverse.rs`**

Key details:
- Sort compiled zones by longest zone suffix (most specific first) so nested delegations resolve cleanly.
- Parse `a.b.c.d.in-addr.arpa.` back into `Ipv4Addr` (`d.c.b.a`) and 32-nibble `ip6.arpa.` into `Ipv6Addr` + reversed nibble string for `{nibble}` and `{ip-dash}` tokens.
- Expand Auto-PTR template tokens: `{a}`, `{b}`, `{c}`, `{d}`, `{ip-dash}`, `{nibble}`.
- Return `AA=1`, `QR=1`, `RA=0` (authoritative response), preserving `req_id` and `req_rd`. Return `NXDOMAIN` + `SOA` in Authority if QNAME is inside the zone but has neither override nor Auto-PTR template (or invalid octet/nibble count).

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/reverse.rs
git commit -m "feat(edge): add public authoritative reverse DNS engine with auto-PTR templates"
```

---

### Task 5: Sharded Profile-Partitioned L1 Hot Cache (`edge/src/cache.rs`) & Non-Blocking Telemetry Ring (`edge/src/telemetry.rs`)

**Files:**
- Create: `edge/src/cache.rs`
- Create: `edge/src/telemetry.rs`
- Modify: `edge/src/lib.rs` (export `pub mod cache; pub mod telemetry;`)

**Interfaces:**
- Consumes: `ahash::AHashMap`, `serde::Serialize`
- Produces:
  - `mod cache`:
    - `pub struct CacheKey { pub policy_profile: u16, pub qname: String, pub qtype: u16, pub dnssec_ok: bool }`
    - `pub struct CacheLookup { pub wire: Vec<u8>, pub stale: bool, pub remaining_ttl: u32 }`
    - `pub struct L1Cache`
    - `impl L1Cache`:
      - `pub fn new(max_entries: usize, serve_stale_secs: u64) -> Self`
      - `pub fn get(&self, key: &CacheKey, now: Instant) -> Option<CacheLookup>` (returns fresh hit only)
      - `pub fn get_stale(&self, key: &CacheKey, now: Instant) -> Option<CacheLookup>` (returns stale hit within `serve_stale_secs` window when upstream fails)
      - `pub fn insert(&self, key: CacheKey, wire: Vec<u8>, ttl_secs: u32, now: Instant)`
      - `pub fn flush(&self)`
      - `pub fn len(&self) -> usize`
  - `mod telemetry`:
    - `pub struct QueryEvent { pub ts: i64, pub client_ip: String, pub subnet_group: String, pub domain: String, pub qtype: String, pub rcode: String, pub action: String, pub rule_source: String, pub latency_us: u64, pub cache_hit: bool }`
    - `pub struct EdgeStatsSnapshot { pub total_queries: u64, pub cache_hits: u64, pub cache_misses: u64, pub blocked_komdigi: u64, pub blocked_custom: u64, pub refused_count: u64, pub servfail_count: u64, pub rrl_drops: u64, pub rrl_slips: u64, pub reverse_auth_hits: u64, pub dropped_events: u64 }`
    - `pub struct TelemetryRing`
    - `impl TelemetryRing`:
      - `pub fn new(capacity: usize) -> Self`
      - `pub fn try_push(&self, event: QueryEvent) -> bool` (non-blocking; increments `dropped_events` when full)
      - `pub fn drain(&self, max: usize) -> (Vec<QueryEvent>, u64)` (returns drained events + cumulative `dropped_events`)
      - `pub fn stats_snapshot(&self) -> EdgeStatsSnapshot`

- [ ] **Step 1: Write failing unit tests in `edge/src/cache.rs` and `edge/src/telemetry.rs`**

Pin **Review Focus #2** (cross-profile cache isolation), TTL expiry + `serve-stale` window, `flush()`, and **Review Focus #5** (non-blocking `TelemetryRing` overflow incrementing `dropped_events`):

```rust
// In edge/src/cache.rs #[cfg(test)]
#[test]
fn cache_partitions_by_policy_profile_and_supports_serve_stale() {
    let cache = L1Cache::new(1024, 60);
    let t0 = Instant::now();
    let k_pppoe = CacheKey::new(1, "example.com.", 1, false);
    let k_bypass = CacheKey::new(2, "example.com.", 1, false);

    cache.insert(k_pppoe.clone(), vec![1, 2, 3], 10, t0);
    assert!(cache.get(&k_bypass, t0).is_none(), "bypass profile must not see pppoe cache");

    let hit = cache.get(&k_pppoe, t0 + Duration::from_secs(4)).unwrap();
    assert!(!hit.stale);
    assert_eq!(hit.remaining_ttl, 6);

    // Expired after 12s -> get returns None, get_stale returns stale hit within 60s window
    assert!(cache.get(&k_pppoe, t0 + Duration::from_secs(12)).is_none());
    let stale = cache.get_stale(&k_pppoe, t0 + Duration::from_secs(12)).unwrap();
    assert!(stale.stale);
    // Past serve-stale window (75s) -> None
    assert!(cache.get_stale(&k_pppoe, t0 + Duration::from_secs(75)).is_none());
}
```

And in `edge/src/telemetry.rs`:
```rust
#[test]
fn ring_buffer_drops_safely_on_overflow_without_blocking() {
    let ring = TelemetryRing::new(4);
    for i in 0..10 {
        let ev = QueryEvent {
            ts: i,
            client_ip: "192.168.88.5".into(),
            subnet_group: "pppoe".into(),
            domain: format!("d{i}.test"),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            action: "allow".into(),
            rule_source: "unbound".into(),
            latency_us: 120,
            cache_hit: false,
        };
        let pushed = ring.try_push(ev);
        assert_eq!(pushed, i < 4);
    }
    let (events, dropped) = ring.drain(10);
    assert_eq!(events.len(), 4);
    assert_eq!(dropped, 6);
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test cache && cargo test telemetry`
Expected: FAIL with missing modules.

- [ ] **Step 3: Implement `edge/src/cache.rs` and `edge/src/telemetry.rs`**

- `cache.rs`: 64-shard `Mutex<AHashMap<CacheKey, CacheEntry>>` (plus per-shard bounded eviction removing expired entries first, then oldest `inserted_at` entry when `shard.len() >= shard_cap`). Normalize `qname` lowercase in `CacheKey::new`.
- `telemetry.rs`: Bounded `Mutex<VecDeque<QueryEvent>>` using `try_lock()` so `try_push` returns `false` and increments `dropped_events: AtomicU64` whenever `deque.len() >= cap` or lock is contended — guaranteeing the DNS hot path NEVER blocks even during `DRAIN_TELEMETRY`. Use `AtomicU64` (`Ordering::Relaxed`) for all `EdgeStatsSnapshot` counters.

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/cache.rs edge/src/telemetry.rs
git commit -m "feat(edge): add profile-partitioned L1 cache and non-blocking telemetry ring"
```

---

### Task 6: Unbound Upstream Client (`edge/src/upstream.rs`) & 9-Step DNS Pipeline (`edge/src/pipeline.rs`)

**Files:**
- Create: `edge/src/upstream.rs`
- Create: `edge/src/pipeline.rs`
- Modify: `edge/src/lib.rs` (export `pub mod upstream; pub mod pipeline;`)

**Interfaces:**
- Consumes: `crate::snapshot::*`, `crate::trie::*`, `crate::policy::*`, `crate::rrl::*`, `crate::reverse::*`, `crate::cache::*`, `crate::telemetry::*`, `arc_swap::ArcSwap`, `hickory_proto::*`
- Produces:
  - `mod upstream`:
    - `pub struct UpstreamClient`
    - `impl UpstreamClient`:
      - `pub fn new(addr: SocketAddr, timeout: Duration) -> Self`
      - `pub async fn forward(&self, query_wire: &[u8]) -> Result<Vec<u8>, UpstreamError>` (sends UDP to Unbound; if response has `TC=1` bit set, automatically retries over TCP with RFC 1035 2-byte length prefix and returns full response!)
  - `mod pipeline`:
    - `pub struct CompiledSnapshot { pub version: u64, pub komdigi_serial: u32, pub rpz_domain_count: usize, pub rrl: RrlConfig, pub reverse: ReverseEngine, pub policies: PolicyTable, pub local_overrides: AHashMap<String, LocalOverrideSpec>, pub global_whitelist: SuffixTrie, pub custom_blocklist: SuffixTrie, pub custom_block_actions: Vec<Option<BlockAction>>, pub komdigi_rpz: SuffixTrie, pub default_block_ipv4: Option<Ipv4Addr>, pub default_block_ipv6: Option<Ipv6Addr>, pub block_ttl: u32 }`
    - `impl CompiledSnapshot`:
      - `pub fn empty() -> Self`
      - `pub fn from_snapshot_file(path: &Path) -> Result<Self, String>`
      - `pub fn from_parts(version: u64, komdigi_serial: u32, meta: SnapshotMeta, rpz_builder: SuffixTrieBuilder) -> Result<Self, String>`
    - `pub struct ReloadResult { pub snapshot_version: u64, pub komdigi_serial: u32, pub rpz_domain_count: usize, pub reload_ms: u64 }`
    - `pub struct FullEdgeStats { pub snapshot_version: u64, pub komdigi_serial: u32, pub rpz_domain_count: usize, pub cache_entries: usize, pub counters: EdgeStatsSnapshot }`
    - `pub struct EdgeRuntime`
    - `impl EdgeRuntime`:
      - `pub fn new(initial: CompiledSnapshot, upstream: UpstreamClient, cache: L1Cache, telemetry: Arc<TelemetryRing>) -> Self`
      - `pub fn reload_snapshot(&self, path: &Path) -> Result<ReloadResult, String>` (compiles off hot path, atomically swaps `ArcSwap<CompiledSnapshot>`, updates `RrlLimiter` config, flushes L1 cache)
      - `pub async fn handle_packet(&self, wire: &[u8], client_ip: IpAddr, is_tcp: bool) -> Option<Vec<u8>>` (executes exact 9-step pipeline; returns `None` only when RRL drops packet or packet is < 12 bytes)
      - `pub fn stats(&self) -> FullEdgeStats`
      - `pub fn flush_cache(&self)`
      - `pub fn drain_telemetry(&self, max: usize) -> (Vec<QueryEvent>, u64)`

- [ ] **Step 1: Write failing unit/async tests in `edge/src/upstream.rs` and `edge/src/pipeline.rs`**

Pin **Review Focus #1** (`A` → block IP, `AAAA`/`HTTPS`(65)/`SVCB`(64) → clean `NODATA`), **Review Focus #2** (cache isolation between `pppoe` and `noc-bypass`), **Review Focus #3** (external IP gets `REFUSED` for recursion & `AA=1` for reverse PTR), and **Review Focus #5** (mock UDP returning `TC=1` → transparent TCP fallback + `serve-stale` when upstream times out):

```rust
// In edge/src/pipeline.rs #[cfg(test)]
#[tokio::test]
async fn blocked_domain_returns_ipv4_redirect_and_nodata_for_aaaa_https_svcb() {
    // Setup CompiledSnapshot with:
    // - pppoe subnet 192.168.88.0/24 (filtering_enabled=true, block_ipv4=103.180.196.169, block_ipv6=None)
    // - noc-bypass subnet 10.10.0.0/24 (filtering_enabled=false)
    // - komdigi RPZ containing "judi.test"
    // - mock upstream returning 1.2.3.4 for any A query
    // Assert:
    // 1. PPPoE client querying A judi.test -> NOERROR, 1 answer = 103.180.196.169, TTL=60
    // 2. PPPoE client querying AAAA judi.test -> NOERROR, 0 answers (NODATA, never calls upstream!)
    // 3. PPPoE client querying HTTPS (65) judi.test -> NOERROR, 0 answers (NODATA)
    // 4. PPPoE client querying SVCB (64) judi.test -> NOERROR, 0 answers (NODATA)
    // 5. NOC bypass client querying A judi.test -> NOERROR, 1 answer = 1.2.3.4 (from upstream, not poisoned by pppoe)
    // 6. PPPoE client querying A judi.test again -> still 103.180.196.169 (not poisoned by noc-bypass cache!)
    // 7. External IP 8.8.8.8 querying A google.com -> REFUSED
}
```

And in `edge/src/upstream.rs`:
```rust
#[tokio::test]
async fn retries_over_tcp_when_udp_response_sets_tc_flag() {
    // Bind UDP + TCP listener on the SAME 127.0.0.1 ephemeral port:
    // - UDP handler replies with TC=1 and 0 answers
    // - TCP handler replies with TC=0 and full A record 93.184.216.34
    // Assert UpstreamClient::forward returns the full TCP answer with matching query ID.
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test upstream && cargo test pipeline`
Expected: FAIL with missing modules.

- [ ] **Step 3: Implement `edge/src/upstream.rs` and `edge/src/pipeline.rs`**

Key details:
- `upstream.rs`: Bind ephemeral UDP socket matching upstream IP family, send query, read response with `tokio::time::timeout`. Check DNS header flags byte 2 bit `0x02` (`TC=1`); if set, connect TCP to the same `SocketAddr`, send 2-byte big-endian length + query, read 2-byte length + full response. Validate response ID matches query ID.
- `pipeline.rs`: Follow the exact 9-step order from Spec Section 5.1:
  1. Wire parse (`Message::from_vec`); `< 12` bytes → `None`, malformed wire → `FORMERR`.
  2. RRL check (`Drop` → `None` + `rrl_drops++`, `SlipTruncate` → empty `TC=1` response + `rrl_slips++`).
  3. Authoritative Reverse DNS check (`snap.reverse.resolve(...)` → return immediately with `AA=1` for ANY IP + `reverse_auth_hits++`).
  4. Subnet policy lookup (`snap.policies.lookup(client_ip)`); `None` or `!allow_recursion` → `REFUSED` + `refused_count++`.
  5. Local overrides check (`snap.local_overrides.get(&norm_qname)`).
  6. Filtering engine (if `policy.filtering_enabled`):
     - `global_whitelist.lookup` or `policy.whitelist.lookup` → passthru
     - `custom_blocklist.lookup` → block (`rule_source = "custom"`, `blocked_custom++`)
     - `komdigi_rpz.lookup` → block (`rule_source = "komdigi_rpz"`, `blocked_komdigi++`)
     - Block synthesis: for `BlockPageRedirect`, answer `A` with `block_ipv4` (`TTL = block_ttl`), answer `AAAA` with `block_ipv6` if configured else clean `NODATA`, answer `RecordType::HTTPS` (65) / `RecordType::SVCB` (64) / all other types with clean `NODATA`.
  7. L1 Cache lookup keyed by `(policy.policy_profile, norm_qname, qtype_u16, dnssec_ok)`; rewrite query ID and decrement answer TTLs on wire hit (`cache_hits++`).
  8. Upstream forward (`cache_misses++`); on success cache if `NOERROR`/`NXDOMAIN` with min RR TTL `> 0` (capped at 86400s); on upstream error check `cache.get_stale(...)` (rewrite TTL to 5s) before falling back to `SERVFAIL` (`servfail_count++`).
  9. Non-blocking `telemetry.try_push(QueryEvent { ... })`.

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/upstream.rs edge/src/pipeline.rs
git commit -m "feat(edge): add Unbound upstream client and deterministic 9-step DNS pipeline"
```

---

### Task 7: Unix Domain Socket IPC Server (`/run/deka-dns/edge.sock`) & Atomic Hot-Swap (`edge/src/ipc.rs`)

**Files:**
- Create: `edge/src/ipc.rs`
- Modify: `edge/src/lib.rs` (export `pub mod ipc;`)

**Interfaces:**
- Consumes: `crate::pipeline::EdgeRuntime`, `tokio::net::UnixListener`
- Produces:
  - `mod ipc`:
    - NDJSON request/response protocol over Unix socket:
      - `{"cmd":"PING"}` → `{"ok":true,"version":"...","snapshot_version":u64,"komdigi_serial":u32,"uptime_secs":u64}`
      - `{"cmd":"STATS"}` → `{"ok":true,"stats":{...}}`
      - `{"cmd":"RELOAD_SNAPSHOT","path":"..."}` → `{"ok":true,"snapshot_version":u64,"komdigi_serial":u32,"rpz_domain_count":usize,"reload_ms":u64}` (or `{"ok":false,"error":"..."}` preserving old snapshot)
      - `{"cmd":"FLUSH_CACHE"}` → `{"ok":true}`
      - `{"cmd":"DRAIN_TELEMETRY","max":usize}` → `{"ok":true,"dropped_events":u64,"events":[...]}`
    - `pub struct IpcServer`
    - `impl IpcServer`:
      - `pub fn bind(socket_path: &Path, runtime: Arc<EdgeRuntime>, version: String) -> Result<Self, std::io::Error>` (creates parent dir `0700`, removes stale socket file if present, binds `UnixListener`, sets socket mode `0600` via `std::os::unix::fs::PermissionsExt`)
      - `pub async fn serve(self, shutdown: tokio::sync::watch::Receiver<bool>)`

- [ ] **Step 1: Write failing async tests in `edge/src/ipc.rs`**

Pin directory `0700` & socket `0600` permissions (Global Constraint), all 5 NDJSON commands, and **Review Focus #4** (corrupt snapshot `RELOAD_SNAPSHOT` returns `ok: false` while preserving previous snapshot version and rules):

```rust
#[tokio::test]
async fn ipc_permissions_reload_corrupt_rollback_and_telemetry_drain() {
    // 1. Bind IpcServer to TempDir/ipc/edge.sock -> verify parent dir mode 0o700 and socket mode 0o600
    // 2. Send PING -> ok: true, snapshot_version: 0
    // 3. Write valid DEKASNAP v1 (version=5, rpz=["blocked.test"]) -> send RELOAD_SNAPSHOT -> ok: true, snapshot_version: 5, rpz_domain_count: 1
    // 4. Write tampered DEKASNAP (flipped byte) -> send RELOAD_SNAPSHOT -> ok: false; send STATS -> snapshot_version still 5!
    // 5. Push 2 telemetry events -> send DRAIN_TELEMETRY max=10 -> ok: true, events.len() == 2
    // 6. Send FLUSH_CACHE -> ok: true
}
```

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test ipc`
Expected: FAIL with missing module.

- [ ] **Step 3: Implement `edge/src/ipc.rs`**

Key details:
- Enforce `0o700` on parent directory and `0o600` on bound socket immediately after `UnixListener::bind`.
- Handle multiple newline-delimited commands per connection with bounded line length (`64 KiB`) and clean EOF handling.
- Execute `runtime.reload_snapshot(path)` inside `tokio::task::spawn_blocking` so reading/decompressing a multi-megabyte RPZ snapshot NEVER blocks Tokio worker threads serving UDP/TCP DNS traffic.
- Remove socket file on graceful shutdown.

- [ ] **Step 4: Verify GREEN and Rust quality gates**

Run: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/ipc.rs
git commit -m "feat(edge): add 0600 Unix socket IPC server with atomic snapshot hot-swap"
```

---

### Task 8: Async UDP/TCP DNS Server (`edge/src/server.rs`), `deka-edge` CLI (`edge/src/main.rs`) & Full E2E Suite (`edge/tests/e2e_dns.rs`)

**Files:**
- Create: `edge/src/server.rs`
- Create: `edge/src/main.rs`
- Create: `edge/tests/e2e_dns.rs`
- Modify: `edge/src/lib.rs` (export `pub mod server;`)

**Interfaces:**
- Consumes: `crate::pipeline::EdgeRuntime`, `crate::ipc::IpcServer`, `clap::Parser`, `tokio::net::{UdpSocket, TcpListener}`
- Produces:
  - `mod server`:
    - `pub struct DnsServer`
    - `impl DnsServer`:
      - `pub async fn bind(udp_addr: SocketAddr, tcp_addr: SocketAddr, runtime: Arc<EdgeRuntime>) -> std::io::Result<Self>`
      - `pub fn udp_local_addr(&self) -> SocketAddr`
      - `pub fn tcp_local_addr(&self) -> SocketAddr`
      - `pub async fn serve(self, shutdown: tokio::sync::watch::Receiver<bool>)`
  - Binary `deka-edge` (`edge/src/main.rs`):
    - CLI options: `--listen-udp` (default `0.0.0.0:53`), `--listen-tcp` (default `0.0.0.0:53`), `--upstream` (default `127.0.0.1:5353`), `--snapshot` (default `/var/lib/deka-dns/snapshots/active-edge.bin`), `--ipc-socket` (default `/run/deka-dns/edge.sock`), `--cache-max-entries` (default `200000`), `--serve-stale-secs` (default `60`), `--telemetry-capacity` (default `65536`), `--version`
    - Cold-start loads `--snapshot` if file exists; if absent (`NotFound`), starts cleanly with `CompiledSnapshot::empty()` (refuses unknown recursive queries).

- [ ] **Step 1: Write failing E2E integration tests in `edge/tests/e2e_dns.rs`**

Pin all 5 Review Focus scenarios end-to-end over real UDP, TCP, and Unix domain sockets:
1. Cold-start from an existing `DEKASNAP` file (`active-edge.bin`) without any control plane running.
2. PPPoE client (`127.0.0.1` mapped in test policy) querying:
   - Normal domain → forwarded to mock Unbound → cached in L1 (`STATS` confirms `cache_hits` increments on second query).
   - Komdigi RPZ blocked domain (`judi.test`): `A` → `103.180.196.169`, `AAAA` → `NODATA`, `HTTPS` (65) → `NODATA`, `SVCB` (64) → `NODATA`.
   - Public Authoritative Reverse DNS (`169.196.180.103.in-addr.arpa.`) → `AA=1` `PTR 103-180-196-169.as149369.deka.net.id.` over both UDP and TCP.
3. Unlisted client policy (`127.0.0.1` NOT in subnet policy in a separate test) → `REFUSED` for `google.com`, while `169.196.180.103.in-addr.arpa.` STILL returns `AA=1` `PTR`.
4. Live zero-drop `RELOAD_SNAPSHOT` over Unix socket (`edge.sock`) adding a newly blocked domain `baru-blokir.test` while concurrent UDP queries are in flight, followed by a corrupted snapshot `RELOAD_SNAPSHOT` returning `ok: false` and leaving `baru-blokir.test` blocked.
5. `DRAIN_TELEMETRY` over `edge.sock` returning structured `QueryEvent` records matching the queries served.

- [ ] **Step 2: Run tests to verify RED**

Run: `cargo test --test e2e_dns`
Expected: FAIL with missing `server` module.

- [ ] **Step 3: Implement `edge/src/server.rs` and `edge/src/main.rs`**

Key details:
- `server.rs`:
  - UDP loop receives datagrams into 4096-byte buffer and spawns lightweight async tasks (bounded by semaphore e.g. `4096` permits so floods cannot spawn unbounded tasks) calling `runtime.handle_packet(&buf[..n], peer.ip(), false)` and sending response back via `Arc<UdpSocket>`.
  - TCP loop accepts connections (bounded semaphore e.g. `1024` concurrent connections), reads 2-byte big-endian length-prefixed queries in a loop with 10s idle timeout per connection, calls `runtime.handle_packet(..., true)`, and writes 2-byte length + response.
- `main.rs`:
  - Parses `clap` args, initializes `tracing_subscriber`, loads initial snapshot (cold-start), wires `UpstreamClient`, `L1Cache`, `TelemetryRing`, `EdgeRuntime`, `DnsServer`, and `IpcServer`, waits for `SIGINT`/`SIGTERM`, triggers watch shutdown channel cleanly.

- [ ] **Step 4: Run full Milestone 2 Rust & workspace verification gates**

Run (from `edge/`):
```bash
export RUSTUP_HOME=/home/dhedhy/.rustup CARGO_HOME=/home/dhedhy/.cargo PATH="/home/dhedhy/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo build --release
./target/release/deka-edge --version
```
And from repo root:
```bash
export PATH="/home/dhedhy/Apps/go-sdk/go/bin:$PATH"
go test -race ./...
```
Expected: All Rust unit + E2E tests PASS, `cargo fmt` and `cargo clippy -D warnings` exit 0, release binary builds cleanly and prints version, and Go tests remain green.

- [ ] **Step 5: Commit**

```bash
git add edge/src/lib.rs edge/src/server.rs edge/src/main.rs edge/tests/e2e_dns.rs
git commit -m "feat(edge): implement async UDP/TCP DNS server, CLI, and E2E integration tests"
```
