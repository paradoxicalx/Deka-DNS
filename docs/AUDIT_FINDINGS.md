# Deka-DNS Code Audit Findings

- **Date:** 2026-12-15
- **Scope:** Go control plane (`cmd/`, `internal/`), Rust data plane (`edge/src/`), frontend (`web/src/`, grep-level only), deploy files.
- **Method:** static reading plus targeted greps. No finding below has been reproduced by running code unless marked **Verified**.
- **Status of this document:** a backlog. Nothing has been fixed. Per `AGENTS.md`, every fix must start with a failing test (TDD) and pass the quality gates before it is claimed done.

## How to read this

| Field | Meaning |
| --- | --- |
| Severity | Critical / High / Medium / Low, judged against the invariants in `AGENTS.md` section 3 and ISP-scale load. |
| Confidence | **Read** = I read the code and the reasoning holds. **Verify** = plausible, but a test or a read of a third-party library is needed first. |
| Location | File plus function. Line numbers are given only where I captured them; they may drift. |

## Gate status observed during the audit

| Gate | Result |
| --- | --- |
| `go vet ./...` (golang:1.26 container) | **Pass** (before and after group 1 fixes) |
| `go test -race ./...` | First run (before any fix): 1 failure, `internal/api` `TestTelemetryClusterRemotePaginationOver1000` (`telemetry_alerts_test.go:1125`, got `Total=50 len=0`). After the group 1 fixes the full run passed, including that test, with no change to the pagination code, so it is **suspected flaky** and not yet investigated. Re-run it repeatedly before trusting it. |
| `cargo fmt/clippy/test` | **Not run** (Rust toolchain not installed on the host) |
| `npm run typecheck/build` | **Not run** (Node not installed on the host) |

## Remediation status

Work on group 1 ("security core") and part of group 2 ("sync correctness") started on 2026-12-15. Each item below was written test-first (the new test was run and seen failing before the fix).

| ID | Status | What changed | What is still open |
| --- | --- | --- | --- |
| HI-04 | **Fixed** | `newControlPlaneHTTPServer` in `cmd/deka-dns/main.go` sets `ReadHeaderTimeout` 10s, `IdleTimeout` 120s, `MaxHeaderBytes` 64 KiB. Shutdown now force-closes after the 2s grace period. No `WriteTimeout`, on purpose (exports and WebSockets). | - |
| HI-05 | **Fixed** | Per-IP (10 failures / 10 min, block 10 min) and per-username (20 failures / 10 min, block 1 min) throttling with `429` + `Retry-After` (`internal/api/login_limiter.go`); at most 4 concurrent Argon2 verifications (`503` beyond that); unknown and disabled users now pay a full Argon2 cost (`auth.BurnPasswordVerify`); `VerifyPassword` caps stored parameters (m <= 256 MiB, t <= 10, p <= 16); a block event is written to the audit log as `auth.login_blocked`. | Individual failed logins are deliberately not audited (audit rows replicate by gossip and would be floodable); they are only throttled. The limiter is per node and in memory. |
| HI-06 | **Mostly fixed** | Cookie/Bearer sessions are re-checked against the live user record on every request (`auth.AuthenticateWithLookup`): disabled or deleted users are rejected, the role comes from the store, and a password change invalidates older sessions through a password-hash fingerprint claim (`pv`). `reset-admin` therefore also ends old sessions. Tokens without `pv` are refused, so everyone logs in once after deploying. | Explicit logout now revokes through a replicated per-user epoch (see "Logout revocation" below). |
| HI-13 | **Mostly fixed** | `HandleJoin` serializes joins, refuses a `node_id` that already exists (including tombstones), signs the CSR and computes state before it consumes the token (a bad CSR no longer burns a single-use token), and validates `advertise_addr` (`host:port`, valid port, not unspecified/multicast/zoned, valid hostname). | `advertise_addr` can still point at private or loopback addresses (required by the lab and by tests), so the "other nodes dial it" concern is reduced, not removed. Token use is still burned if the final peer insert fails. |
| CR-02 | **Partly fixed** | `handleInternalGossip` now merges state only from peers that are active members of the receiving node's own peer table. A node with a valid certificate that is unknown or removed gets `403` and nothing is merged. Reproduced first: an unknown node injected an admin user. | No certificate revocation list or shorter leaf lifetime; merged users and policies are still not schema-validated; a still-listed but compromised node remains trusted. |
| HI-01 | **Mostly fixed** | `PUT /cluster/policies/{key}` now validates the payload with the same parser Sync uses (`syncer.ValidatePolicyPayload`, shared through `applyPolicyPayload`) and answers `400 INVALID_POLICY` without storing or bumping the version. Reproduced first through the API. | Unknown keys are still accepted as any valid JSON (existing clients and tests use free-form keys). Semantic checks (for example an invalid CIDR inside `subnet_policies`) are not covered. Gossip merge does not validate, so a bad policy already stored, or sent by an old node, can still break Sync. |
| HI-02 | **Fixed** | When a merged policy changes stored content and this node's applied version is not below the highest policy version, `mergePolicies` lowers `applied_policy_version` to `max-1` so the node shows Pending Sync (`markPendingIfUnapplied`). Identical re-deliveries change nothing. This is a deliberate refinement of the rule "gossip never touches applied_policy_version": it still never applies anything or raises the value. | Versions are still `local max + 1`, so equal numbers on different nodes remain possible; the status is now correct despite that. |
| HI-03 | **Re-rated, no code change** | On closer reading the order (compile and reload the edge, then persist `applied_policy_version`) is the safe one: a later failure leaves the node on the new snapshot but still flagged Pending Sync, and Sync Now is idempotent, so a retry converges. The block page config is validated before the edge is touched, which makes the remaining failure window small. Downgraded from High to Low. | The backup snapshot is removed after a successful reload, so there is no rollback for failures after that point. |
| ME-32 / ME-38 | **Fixed** | `handle_packet` runs RRL right after the 12-byte header check, before `Message::from_vec`. Over-limit sources cost one bucket lookup and no longer receive FORMERR or NOTIMP. The slip reply parses lazily (`rrl_slip_response`) and drops anything that is not a plain query with a question. Test: `rrl_applies_before_parsing_so_over_limit_ip_gets_no_formerr_or_notimp`. | Behavior change: a malformed packet now spends a token, so a client that is already over the limit gets silence instead of FORMERR. Reverse-zone answers are unchanged and still limited only by RRL. |
| HI-12 | **Fixed** | `drain` now swaps the queue out under the lock (`split_off` plus `mem::replace`) and collects after releasing it, so concurrent `try_push` calls are no longer counted as dropped during a large drain. When the ring is full, blocked, SERVFAIL and REFUSED events evict the oldest ordinary event (bounded scan of 64 entries) instead of being dropped; arrival order is preserved. Tests: `priority_events_survive_a_ring_full_of_ordinary_events`, `partial_drain_keeps_remaining_events_in_order`. | Evicted ordinary events are added to `dropped_events`. If the first 64 entries are all priority events, a new priority event is still dropped. The ring still uses one mutex; a sharded ring is the next step if contention shows up. |
| HI-11 | **Fixed (needs deploy of both binaries)** | Edge: `load_initial_snapshot` tries `<active-edge.bin>.lkg` when the active snapshot is missing, unreadable, or corrupt, and only then starts empty. Control plane: after the edge accepts a snapshot, `refreshLastKnownGood` copies it to `active-edge.bin.lkg` (temp file plus atomic rename); a rejected reload leaves the previous copy untouched. Tests: `load_initial_snapshot_falls_back_to_last_known_good_copy`, `TestApplyLocalNowKeepsLastKnownGoodSnapshot`. | The audit text said the Go side keeps a `.bak`; in fact that backup is a temp file deleted after a successful reload, so no persistent last-known-good existed before this change. A node upgraded without a fresh Sync Now has no `.lkg` until its next successful sync. Copy failures are ignored (best effort). The condition is logged by the edge but not yet exposed in IPC stats or alerts. |
| HI-09 | **Fixed** | `EdgeRuntime` has a separate `upstream_slots` semaphore (default 1024, `with_max_upstream_inflight` to override) smaller than the server's 4096 packet-task limit. A cache miss takes a slot with `try_acquire`; when none is free it answers from stale cache or SERVFAIL immediately and never queues. Cache hits, blocked domains, reverse zones, and REFUSED no longer depend on Unbound speed. Test: `exhausted_upstream_slots_fail_fast_without_affecting_local_answers`. | The 1024 default is a judgement call, not measured; tune it against real Unbound capacity. It is not yet exposed as a CLI flag. Under a random-subdomain attack legitimate cache misses also get SERVFAIL once the slots are full (fail fast instead of fail slow). |
| HI-08 | **Mostly fixed** | `transferZone` closes its connection on every path, and when it stops reading early (stream error or record limit) it closes the connection and drains the producer channel, so the miekg goroutine cannot block forever. A record limit (`maxXFRRecords`, 12M) stops an oversized zone. A shrink guard (`checkZoneShrink`) refuses to replace a populated list with an empty zone, or with one that lost more than half of its domains once the previous list had at least 100, unless the operator sets `allow_large_shrink` in the Komdigi config; the refusal is stored as the last sync error and the previous bundle stays. `SyncOnce` no longer holds the file lock during network I/O: `syncMu` serializes whole syncs (and `ApplyMirroredBundle`) while `mu` covers only the short local read and write sections, so Sync Now's `LoadDomains` is not stuck behind a transfer. Tests: `TestSyncRejectsEmptyOrCollapsedZoneAndKeepsTheBlocklist`, `TestTransferRecordLimitStopsAnOversizedZone`, `TestTransferClosesItsConnectionWhenFinished`, `TestLoadDomainsIsNotBlockedByANetworkTransfer`; the guard, limit and lock tests were seen failing first. | The connection-close test passed before the fix (the connection was released anyway, probably by the transfer library or the GC), so the leak on normal completion was not reproduced; the explicit close is defensive. Not done: records are still held as `dns.RR` objects until the transfer ends (peak memory for a 3M-domain zone is still large; the record limit only bounds it), `prevDomains` is still loaded in full, and there is no TSIG, so an on-path attacker can still send a plausible full-size zone. `ApplyMirroredBundle` still holds the file lock while reading the peer stream. |
| ME-29 | **Partly fixed** | Remote command stdout and stderr are capped at 1 MiB each (`syncBuffer`, with a truncation marker; over-cap writes still report success so the remote command is not broken), and `DownloadFile` now rejects `maxBytes <= 0` instead of reading the whole file. Tests: `TestSyncBufferCapsRemoteOutput`, `TestSyncBufferDefaultCapIsBounded`, `TestDownloadFileRequiresAPositiveLimit`. | Host keys are still trust-on-first-use when no fingerprint is supplied (kept for zero-touch provisioning; the UI should show the observed fingerprint). `Run` still relies on callers to `ShellQuote`. The cancel path does not leak: `done` is buffered and `Wait` returns once the session is closed. |
| ME-20 | **Not done** | Skipped on purpose: the fix needs a streaming snapshot encoder and there is no measurement showing the 150-250 MB figure is a problem in practice; rewriting without a benchmark risks the snapshot format that the edge depends on. | Revisit if memory on the control plane becomes a concern during Sync Now with a full Komdigi list. |
| ME-01 | **Partly fixed (premise corrected)** | The audit's scenario ("a freshly joined node whose users have not replicated yet can be set up locally") **does not happen on the normal join path**: the join response carries the users together with the peers (`importInitialState`), and in the lab a node joined with `deka-dns join` answered `/auth/setup` with 409 `ALREADY_INITIALIZED` and `needs_setup:false` straight away. What changed anyway: (1) `POST /auth/setup` on a node that knows another active peer but has no users now answers 409 `CLUSTERED` and `/auth/status` no longer offers setup there. This is defense in depth for a clustered node that ends up with no users, which no longer lets anyone create an admin that would replicate; it was proven only by a unit test (`TestSetupIsRefusedOnAClusteredNodeThatHasNoUsersYet`), not reproduced end to end. (2) Any non-empty password was accepted; `auth.ValidatePassword` now requires at least 10 characters (at most 512 bytes) and refuses a password equal to the username, on setup, user creation and password change (`400 WEAK_PASSWORD`, confirmed in the lab). This is the part with real effect. | The policy is not applied to `reset-admin` (a local root recovery tool) or to existing passwords, and there is no breach-list or complexity check. Eight test fixtures that register peers before calling `/auth/setup` now seed their first admin through the store (`seedFirstAdmin`), because the old order is exactly what the guard refuses; the setup endpoint itself is covered by `TestSetup*`. |
| NEW-01 | **Fixed** | Found while testing in the lab, not by reading code: after `docker stop` and `docker start`, node ns3 crash-looped with `unbound-checkconf: trust anchor presented twice`. Cause, proven with three throwaway configs (`only-deka` ok, `only-stock` ok, `both` fails): the product's default drop-in `/etc/unbound/unbound.conf.d/deka-dns.conf` and the Debian/Ubuntu package's own `root-auto-trust-anchor-file.conf` both declare `auto-trust-anchor-file: /var/lib/unbound/root.key`. It is harmless until Unbound has rewritten `root.key` in autotrust format (right after the first start), after which Unbound can no longer be restarted, e.g. after a reboot, and the node loses its recursive backend. `Manager.Apply` could not see it, because it only validates the staged file alone. `Apply` now drops its `auto-trust-anchor-file` line when another `*.conf` in the same directory declares the same path (`TestApplyDoesNotDeclareTheTrustAnchorAnotherDropInAlreadyDeclares` failed first), keeps it when nobody else does (DNSSEC validation needs it), and the lab entrypoint does the same on every start so existing volumes heal. | Only drop-ins in the same directory are considered; a declaration in the main `unbound.conf` itself is not. The staged-file check still cannot catch other conflicts between drop-ins; validating the full effective config would. Nodes already deployed with both files stay broken at their next restart until the next Apply (or removal of the duplicate line). |
| ME-03 | **Partly fixed** | `writeError` now logs the detail of every 500 and returns the stable code with a generic message, so raw database and OS errors (driver text, table names, paths) no longer reach clients. One central change covers all 70-odd handlers that return `err.Error()` on a 500. `TestInternalErrorsDoNotLeakDetailsToClients` failed first (a closed store returned `count active users: sql: database is closed`); `TestClientErrorsKeepTheirMessage` guards that 4xx and 502 messages stay. | 502 and 503 still carry their message on purpose (edge socket path, Komdigi or sync failure reasons): operators need it, and the peer addresses in `PEER_UNREACHABLE` are already visible in the peer list. The proxy `ErrorHandler` still prints the transport error. Operators now find the cause of a 500 only in the node log. |
| ME-11 | **Fixed (opt-in)** | `PUT /cluster/policies/{key}` honours an `If-Match` header holding the policy version (bare or quoted integer, `0` meaning "must not exist"). The comparison runs inside the store transaction, so two editors cannot both pass it; a stale write gets 412 `POLICY_CONFLICT` and is not stored, a malformed value gets 400. Without the header the old last-writer-wins behavior is unchanged. `TestPolicyUpdateHonoursIfMatch` failed first. | The web UI does not send `If-Match` yet (no Node toolchain here), so UI edits can still overwrite each other. Gossip merge is still last-writer-wins by Lamport value. |
| ME-05 | **Partly fixed** | `recordAudit` now adds `source_ip` (the connection's remote address; forwarding headers are ignored because there is no trusted-proxy setting) to object details, writes through a context detached from the request with a 5 s timeout so a client disconnect cannot drop the record, and logs insert failures instead of swallowing them. Tests: `TestAuditEntriesRecordTheSourceAddress`, `TestAuditEntrySurvivesACanceledRequestContext` (both failed first). | For requests relayed by another node the recorded address is that node's, not the end user's. Failed logins are still not audited on purpose (they replicate through gossip and could flood it); only `auth.login_blocked` is. Exports are still not audited. |
| ME-41 | **Not done (decision)** | The IPC socket is `0600` inside a `0700` directory, so only root or the control plane can reach it, and the control plane may keep a connection open between drains; an idle timeout could break that without a clear gain. | Revisit with the control plane's connection behavior in hand. |
| ME-14 | **Partly fixed** | `writeFileWithPerm` now writes a private temp file in the same directory, sets the final mode, fsyncs and renames it over the target, so new key material never sits in a file with an older, looser mode and a crash leaves the old or the new file, never a truncated one. `SaveBundle` writes `node.key` and `ca.key` first and `ca.crt` (the initialization marker) last, so a failed save no longer leaves a node that looks joined but has no key. Tests: `TestSaveBundleWritesTheMarkerLastSoAFailureLeavesNoMarker` and `TestWriteFileWithPermNeverExposesNewContentUnderAnOldMode` failed first; `TestSaveBundleReplacesFilesAtomicallyWithStrictModesAndNoLeftovers` is a regression guard (it passed before). | The directory is not fsynced after the rename, and the other identity files written by `ensureNodeIdentity` outside `SaveBundle` were not reviewed. |
| ME-09 | **Fixed** | Per-query rows (`telemetry/queries`), their export and the live `ws/queries` stream (local and cluster variants) now require the operator role, because they expose subscriber IPs and the domains each resolved. Aggregates (`summary`, `domains`) stay open to viewers. `TestRawQueryLogsRequireOperatorRole` failed first (viewers got 200). | **Behavior change:** a viewer opening the raw-query views in the UI now gets 403, and 14 existing telemetry API test requests that used the viewer client for these routes were switched to the operator client (they had encoded the old rule); the UI was not changed or checked (no Node toolchain here). `telemetry/domains/{domain}` drill-down was not reviewed for per-client data. Exports are still not written to the audit log. **Follow-up found by running the frontend gate:** (1) the Accessed Domains page loaded summary, domains and raw queries in one `Promise.all`, so for a viewer the 403 on the raw queries broke the whole page, aggregates included; the page now skips the raw-query request, hides the Raw and Live tabs and the realtime range for viewers. (2) The export route was operator-only for both scopes although `scope=domains` is an aggregate without client addresses; the route is viewer again and the handler requires operator only for `scope=queries` (the default), `TestExportScopeDecidesWhetherAViewerMayExport` failed first. **Still open:** the summary and the per-domain drilldown (viewer-readable) return `top_clients`, i.e. subscriber IPs with query counts, so the privacy goal is only partly met. Hiding them for viewers is a policy decision that also changes what the UI shows. The committed `web/dist` was last built on 2026-12-08, before the last UI source change (2026-12-14), so the embedded UI stays the old one until `npm run build` is run and `web/dist` is committed. |
| ME-07 | **Fixed** | `reset-admin` accepts `--password-stdin` (one line, trailing newline trimmed, 4 KiB cap), rejects `--password` combined with it, and warns on stderr when `--password` is used. Both tests failed first. | `--password` still works so existing scripts keep running. |
| ME-30 | **Not done (decision)** | Config and staging files stay 0644. Unbound can re-read its configuration after dropping privileges, so 0640 owned by root could make a reload fail; this cannot be verified without a systemd host. | Test on a real host, then tighten together with the unit hardening (ME-27). |
| ME-12 | **Fixed** | `upsertSelfPeer` returns `errNodeRemoved` when this node's own roster row is a tombstone instead of clearing it with a newer Lamport value, so a removed node can no longer undo its removal by restarting; it must join again with a fresh data directory. `TestUpsertSelfPeerDoesNotResurrectARemovedNode` failed first. | The error aborts `serve` startup; the operator sees the message but there is no dedicated CLI hint. Already harmless to other nodes thanks to the membership checks, so this mainly protects the removed node's own state. |
| ME-13 | **Partly fixed** | `JoinCluster` refuses to run when `pki/ca.crt` or `deka-dns.db` already exists in the data directory (`ErrDataDirInitialized`), before decoding the token or contacting the seed, so a one-time token is not burned and an existing identity is not overwritten. `TestJoinClusterRefusesAnAlreadyInitializedDataDir` failed first. | A join that fails halfway (PKI written, state not) now leaves a directory the guard rejects, so the operator must clear it by hand before retrying; there is still no automatic cleanup of a half-joined node. |
| ME-22 | **Partly fixed** | `StreamHub` caps live subscribers (default 64, `SetMaxSubscribers`); the API answers 429 `TOO_MANY_STREAMS`. Tests: `TestStreamHubRefusesSubscribersBeyondItsLimit`, `TestStreamHubHasABoundedDefault` (failed first). | The cap is per node, not per user, so one user can still take every slot. Filters are still evaluated per subscriber per event, and the glob matcher was not reviewed for backtracking cost. |
| ME-19 | **Not done (decision)** | Kept the `127.0.0.1` fallback when the node binds a wildcard address without `--advertise`: single-node and dev use depend on it, and a hard failure would break them. | A node that is later joined by others will advertise an unreachable address; a startup warning would be the next step. |
| ME-40 | **Fixed (bug confirmed)** | The cache stores one wire per `(profile, qname, qtype, DO)`, so an answer cached for an EDNS client (DO=0) carried its OPT record to a later client that sent no EDNS. `rewrite_cached_wire` now drops OPT for non-EDNS clients and adds one (payload 1232) for EDNS clients served from an entry cached without it; both the hit path and the serve-stale path use it. `cached_answer_carries_opt_only_for_clients_that_sent_edns` failed first (RFC 6891 section 6.1.1 violation). | The cache key still ignores the client's advertised payload size and other EDNS options. |
| ME-37 | **Fixed** | TCP now has a per-source-IP cap (32), a 60 s connection lifetime and a 256-query budget per connection, on top of the 10 s idle timeout and the global 1024 slots (`TcpLimits`, `with_tcp_limits`). Tests: `tcp_connections_per_source_ip_are_capped`, `tcp_connection_is_closed_after_its_query_budget`, `tcp_connection_lifetime_is_bounded_even_when_idle_timeout_is_longer`. | The per-IP cap of 32 is a guess for ISP CPE/NAT behavior and is not yet configurable from the CLI; a large CGNAT in front of the resolver could hit it. |
| ME-36 | **Partly fixed** | The per-packet `warn!` when the UDP in-flight limit is hit is now one line per second with a count (`DropLogThrottle`, unit-tested). | There is still one UDP receive loop on one socket and a `to_vec()` plus task spawn per packet; no multi-socket or `SO_REUSEPORT` work was done. |
| ME-04 | **Partly fixed** | A middleware adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store` for `/api/`, and rejects POST/PUT/PATCH/DELETE whose `Origin` is present and does not match the request host (403 `CROSS_ORIGIN`). Requests without `Origin` (CLI, curl) and peer mTLS requests are unaffected. Tests: `TestResponsesCarryBasicSecurityHeaders`, `TestMutatingRequestsFromAnotherOriginAreRejected` (failed first). | **Not set on purpose:** `Content-Security-Policy` (the bundled UI was not verified against a strict policy, and no Node toolchain exists here to test it) and HSTS (it would make self-signed node certificates a hard failure operators cannot click through). A TLS-terminating proxy that rewrites `Host` would trip the Origin check. |
| ME-15 | **Fixed** | `bumpLamportTx` rejects a remote Lamport value above `maxLamportValue` (2^60) or negative with `ErrLamportOutOfRange`, and refuses to advance a local clock already at the bound, so `cur+1` can no longer wrap negative. A rejected gossip push leaves the clock untouched. `TestAdvanceLamportRejectsAbsurdRemoteValues` failed first (MaxInt64 was accepted). | The merge layer still trusts values below the bound; a peer can push the clock to 2^60 once, which only makes later ids large, not wrong. |
| ME-06 | **Fixed** | Join tokens are capped at 7 days and 100 uses (400 above that, including values that overflow `time.Duration`). `TestJoinTokenTTLAndUsesAreCapped` failed first (a one-year token was created). | Existing tokens are unaffected. |
| ME-08 | **Fixed** | `handleLocalWSPing` sets a 4 KiB read limit and a 2 minute read deadline refreshed on each message. `TestWSPingRejectsOversizedMessages` failed first: a 4 MiB message was buffered and echoed back. | The telemetry live-stream WebSocket was not reviewed in this pass. |
| ME-28 | **Partly fixed** | Policy keys must match `^[a-z0-9_]{1,64}$`, and the number of free-form (non-compiled) policies is capped at 64 (409 `POLICY_LIMIT`); new `syncer.IsKnownPolicyKey`. The 1 MiB body cap already bounded each policy. Tests: `TestPolicyKeysAreRestricted`, `TestUnknownPolicyCountIsCapped` (both failed first). | Gossip merge does not apply the key rules or the cap, so a hostile peer can still replicate arbitrary keys. Existing policies with other keys keep working but can no longer be edited through the API if they violate the pattern. |
| ME-10 | **Not done** | The peer reverse-proxy transport has no response-header timeout. A fixed value would break slow proxied exports, so it needs a per-route budget. | Needs a design pass. |
| Logout revocation | **Fixed** | `POST /auth/logout` now bumps a per-user `token_epoch` (migration 005) and the session fingerprint (`auth.SessionFingerprint`) covers it, so every session issued before the logout is refused. At epoch 0 the fingerprint equals the old password fingerprint, so deploying does not log anyone out. The epoch is not part of the row's last-writer-wins clock: `UpsertUser` keeps `MAX(old, new)` and gossip merge raises it even from a row that loses LWW, so a logout reaches every node and a concurrent password or role edit can neither undo it nor be overwritten by it. Tests failed first: `TestLogoutRevokesPreviouslyIssuedSessions` (token still 200 after logout), the store and gossip epoch tests, and `TestSessionFingerprintKeepsTheLegacyValueAtEpochZero`. | **Logout is "log out everywhere"**: it ends the user's sessions in every browser, because there is no per-session id to revoke selectively. Nodes still on the old version ignore the epoch, so a revoked token keeps working there until all nodes are upgraded. Propagation takes one gossip round (about 10 s). Password reset by `reset-admin` still works through the password fingerprint. Login failures and the epoch itself are not audited beyond the new `auth.logout` entry. |
| HI-10 | **Partly fixed** | The 64 KiB UDP receive buffer is no longer allocated and zeroed for every cache miss: `UpstreamClient` keeps a bounded pool (`MAX_POOLED_BUFFERS` = 64, about 4 MiB at most) shared by all clones, and the buffer returns to the pool on success, error and timeout. Tests: `sequential_queries_reuse_one_receive_buffer` (failed to compile before the change) and `timed_out_query_still_returns_its_buffer_and_pool_is_bounded`. | **Not done:** a fresh UDP socket is still bound per miss, and identical in-flight queries are still not coalesced (single-flight), so a popular expiring name can still send duplicate queries to Unbound. Both are larger changes that need a load measurement to justify; no benchmark was run, so the CPU benefit of the pool is unmeasured. |
| HI-07 | **Partly fixed** | The per-connection pragmas (`foreign_keys`, `busy_timeout`, WAL, `synchronous`) moved into the DSN for file-backed databases. `TestPragmasSurviveAReplacedConnection` reproduced the bug first: after `database/sql` replaced the connection, `foreign_keys` and `busy_timeout` were both 0. | **Not done:** the store still uses one connection, so a long `VACUUM` or export query still stalls login, gossip and the API. A read pool would touch every store method and needs a design pass; `Compact` runs only when the telemetry size guard trips. |
| ME-26 | **No change (downgraded to Info)** | Reviewed `runKomdigiPollLoop`: the per-second work is one indexed point read and a small JSON decode, which is negligible. A longer tick would delay the first pull after an operator enables Komdigi by up to the tick length for no measurable gain. | Revisit only if profiling shows it. |
| ME-17, ME-24 | **Not started** | Delta gossip changes the cluster protocol and needs mixed-version handling. The `query_events` index and keyset-pagination work changes API behavior and the write cost of a hot table. Neither was done without a measurement to justify the risk. | Candidates for a dedicated change with benchmarks. |
| CR-01 (stages 2 and 3) | **Mostly fixed** | Stage 2: every node pins the leaf certificate fingerprint a peer first presents (`peer_cert_pins`, migration 004, local only; the seed pins at join time). A different certificate for a pinned node ID is rejected on the API, actor-header and gossip paths, so a leaked CA key cannot impersonate an existing node. Stage 3: deleting a peer rotates the shared session secret (`Manager.RotateJWTSecret`); the new secret travels in gossip state (`JWTSecretRecord`, higher generation wins, only after a rotation) and `TokenManager.SetSecret` applies it, which invalidates every session and actor header signed with the old secret. Tests: `TestPinPeerCertKeepsTheFirstFingerprint`, `TestPeerCertificatePinStopsImpersonationWithAForgedCertificate`, `TestHandleJoinPinsTheIssuedCertificate`, `TestSetSecretInvalidatesTokensIssuedUnderTheOldSecret`, `TestRotateJWTSecretStoresNewGenerationAndNotifies`, `TestMergeGossipAdoptsOnlyNewerSecretGenerations`, `TestDeletingAPeerRotatesTheSessionSecret` (pin and rotation tests were seen failing first). | Trust on first use: a certificate forged for a node before any other node has seen the real one is accepted until a pin exists (the seed pins at join, other nodes at the first heartbeat). A removed node still holds the CA key, so it can mint certificates for new IDs, but they are not cluster members. Rotation reaches a node only through gossip: a node that is offline during removal adopts the new secret when it returns and its sessions end then. Everyone signs in again once after each removal. Upgrade every node before removing one, because nodes on the old version ignore the rotated secret. Not done on purpose: deriving separate JWT and actor-HMAC keys from one master adds only domain separation (every node holds the master) and would break proxying between upgraded and old nodes, so it was skipped. A compromised active node remains a cluster compromise by design. |
| CR-02 / CR-01 (stage 1) | **Partly fixed** | Peer mTLS is now trusted only while the certificate's node is an active member of the local peer table (`Server.activePeerID`), for the API auth path and the internal RPZ bundle download. On the actor-header path a user the node already knows is enforced (disabled or deleted is rejected, the stored role replaces the claimed one); a user not yet replicated by gossip is accepted as claimed, because rejecting it broke every proxied request of a freshly created user. Tests: `TestPeerMTLSRequiresActiveClusterMembership`, `TestPeerActorMustMatchAnActiveStoredUser`; both were confirmed failing without the fix (an unregistered node with a valid certificate and a signed header got 200). A forged header naming a user this node has never heard of is still accepted; closing that needs the certificate pinning and secret rotation below.. | Not yet done: pin each node's certificate fingerprint (a leaked CA key can still forge a certificate for an existing node ID); rotate `jwt_secret` and invalidate sessions when a node is removed (a removed node still holds the secret and can forge session cookies); derive separate keys for session JWT and actor HMAC. Decision: keep the symmetric Proxmox-style trust model (CA key on every node) instead of a single signer or per-node intermediates, which would break the no-SPOF principle. A compromised active node still compromises the cluster. |
| CR-01 | **Not started** | - | Design decision needed: how joining nodes get signing material without receiving the CA key and the shared JWT secret (see section 1). |

## Summary by severity

| Severity | Count |
| --- | --- |
| Critical | 2 |
| High | 13 |
| Medium | 42 |
| Low / Info | 14 |

---

## 1. Critical

### CR-01 Joining node receives the cluster CA private key and the shared JWT secret
- **Location:** `internal/cluster/join.go` (`JoinResponse`, `CAKeyPEM`, `jwt_secret`), `internal/pki/pki.go`.
- **Confidence:** Read.
- **Problem:** every node (and anyone holding a join token) obtains the Root CA key. Any node can mint a valid certificate for any node ID, and the same `jwt_secret` signs admin sessions and inter-node actor headers.
- **Failure scenario:** one compromised or decommissioned node lets an attacker forge an `admin` JWT for the whole cluster and impersonate any peer over mTLS.
- **Suggested fix:** keep the CA key on a single signer role (or use a short-lived intermediate per node); never ship `jwt_secret` to joiners, derive per-node keys instead; separate the key used for JWT from the key used for actor HMAC.

### CR-02 No peer revocation, and gossip is not authorized or validated
- **Location:** `internal/cluster/gossip.go` (`handleInternalGossip`, `mergeUsers`, `mergePolicies`, audit merge), `internal/api/cluster_handlers.go` (`handleDeletePeer`), `internal/pki/sni.go`.
- **Confidence:** Read.
- **Problem:** "delete peer" only soft-deletes the row. There is no CRL or certificate pinning, leaf certs live 5 years and the CA 10 years. The gossip handler checks only that the certificate node ID is well-formed, not that the peer is still known and not deleted. Merges accept user records (with password hashes and roles), policies and audit logs without authorization or schema checks.
- **Failure scenario:** a deleted or hostile node keeps its certificate and pushes `{role: admin}` users or poisoned policies to all peers.
- **Suggested fix:** reject gossip from deleted/unknown peers, add a revocation list distributed with metadata, shorten leaf lifetimes and add rotation, validate every merged record.

---

## 2. High

### HI-01 Policy poison pill: one malformed policy breaks Sync on every node
- **Location:** `internal/api/*` `handlePutPolicy` (no key allow-list or schema), `internal/syncer/syncer.go` `loadPolicyInput`.
- **Confidence:** Read.
- **Problem:** any valid JSON is accepted for any key. `loadPolicyInput` fails on a malformed policy, so **Sync Now fails everywhere**, and the bad policy replicates by gossip.
- **Suggested fix:** validate on write (key allow-list, typed schema, size cap) using the same decoder the syncer uses; make `loadPolicyInput` skip-and-report instead of failing the whole sync.

### HI-02 Policy version is `local MAX(version)+1`, not a cluster-wide counter
- **Location:** policy write path in `internal/store`, `internal/syncer/syncer.go` (`applied_policy_version` vs target).
- **Confidence:** Read (design level).
- **Problem:** two nodes editing different keys at the same time both produce version N+1. A node that applied its own N+1 sees `applied == target` and reports **in sync** while missing the other change. This weakens invariant 4 (Pending Sync).
- **Suggested fix:** derive the version from the Lamport clock or a content hash of the full policy set; compare hashes, not integers.

### HI-03 `ApplyLocalNow` is not atomic after the edge reload
- **Location:** `internal/syncer/syncer.go` (`compileAndReloadEdgeLocked`, backup removed by `defer`).
- **Confidence:** Read.
- **Problem:** after the edge accepts the new snapshot, a failure in block page `UpdateConfig` or `SetMeta` returns an error, but the edge already serves the new snapshot while `applied_policy_version` stays old. The backup is already deleted, so later failures cannot roll back.
- **Suggested fix:** order steps so persistent state is written before the edge reload, or keep the backup until every step succeeds; make the whole apply idempotent.

### HI-04 Public `:8443` server has no `ReadHeaderTimeout`, `IdleTimeout` or `MaxHeaderBytes`
- **Location:** `cmd/deka-dns/main.go` (`http.Server{...}`).
- **Confidence:** Read.
- **Problem:** Slowloris-style connection holding on a public port. `Shutdown` also uses a 2s timeout and ignores the error with no forced `Close`, so hijacked WebSockets can linger.
- **Suggested fix:** set `ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`; force-close after the grace period. (The block page server already sets these.)

### HI-05 Login has no rate limit, lockout or audit; Argon2 cost is attacker-driven
- **Location:** `internal/api/auth_handlers.go`, `internal/auth/password.go` (`VerifyPassword`).
- **Confidence:** Read.
- **Problem:** unauthenticated login runs Argon2id with m=64MB per attempt (memory/CPU DoS). Unknown users return faster than wrong passwords, a timing side channel for user enumeration. `VerifyPassword` trusts the Argon2 parameters stored in the hash with no upper cap, and users arrive through gossip, so a tampered hash can request huge memory. Failed logins are not audited.
- **Suggested fix:** per-IP and per-user throttling with backoff, equalize timing with a dummy hash, cap parameters on decode, audit failures.

### HI-06 Sessions are stateless and never re-checked
- **Location:** `internal/auth/jwt.go`, `internal/auth/middleware.go`.
- **Confidence:** Read.
- **Problem:** a 24h HS256 JWT is not checked against the store. Disabled or deleted users, role changes and password resets take effect only at expiry. Logout does not revoke. `reset-admin` does not invalidate sessions.
- **Suggested fix:** include a per-user `token_version` (or session id) and compare it in the middleware; bump it on password change, role change, disable and logout.

### HI-07 Single SQLite connection: one long query stalls the whole control plane
- **Location:** `internal/store/db.go` (`SetMaxOpenConns(1)`), `Compact`/`VACUUM`, telemetry queries.
- **Confidence:** Read.
- **Problem:** `VACUUM` on a DB up to 2 GB, or a slow export query, blocks login, gossip and API requests. PRAGMAs are applied once through `db.Exec`; if the connection is recycled, `foreign_keys` and `busy_timeout` are lost.
- **Suggested fix:** one writer connection plus a small read pool (WAL allows concurrent readers); move pragmas into the DSN; run `VACUUM` off-peak with progress and a cap.

### HI-08 Komdigi zone transfer: connection and goroutine leak, unbounded memory, long lock
- **Location:** `internal/rpz/komdigi.go` (`transferZone`, `SyncOnce`).
- **Confidence:** Read for memory and lock; **Verify** for the leak.
- **Problems:**
  1. `transferZone` dials a raw connection but only closes it on context cancel or on `tr.In` error. On normal completion, or on an early `return` from the `envCh` loop, the connection is never closed and the miekg producer goroutine can block on the unread channel. Check `miekg/dns` `Transfer` semantics, then add `defer dnsConn.Close()` and drain the channel.
  2. `rrs = append(rrs, env.RR...)` keeps the whole zone as `dns.RR` objects (3M+ domains is on the order of GBs) with no record or byte cap. The cap `maxUncompressedBundleSize` is not applied to XFR.
  3. `SyncOnce` holds `k.mu` for the entire network transfer, so `LoadDomains` (used by Sync Now) blocks for minutes.
  4. `SyncOnce` also loads the previous bundle (`prevDomains`) while holding the transfer, doubling peak memory.
  5. No TSIG and no sanity guard: an on-path attacker or a faulty upstream returning an empty or tiny zone can wipe the blocklist, or inject domains, with no "shrink more than X%" protection.
- **Suggested fix:** close and drain properly, stream records into the compact domain list as they arrive, cap records and bytes, release the lock during network IO, add a shrink/empty guard before replacing the bundle.

### HI-09 Edge: a slow upstream starves every other UDP packet
- **Location:** `edge/src/server.rs:17` (`MAX_UDP_INFLIGHT = 4096`), `server.rs:103-120`; `edge/src/main.rs` (`DEFAULT_UPSTREAM_TIMEOUT` = 3s).
- **Confidence:** Read.
- **Problem:** one global semaphore covers all UDP work. When Unbound is slow or under a random-subdomain attack, up to 4096 tasks wait 3s each, and then packets that need no upstream at all (cache hits, blocked domains, reverse zones, REFUSED) are dropped too.
- **Suggested fix:** acquire a separate, smaller permit only for the upstream stage; when it is exhausted, answer from cache/stale or SERVFAIL quickly instead of dropping.

### HI-10 Edge: heavy per-query upstream cost
- **Location:** `edge/src/upstream.rs:81` and `:86`.
- **Confidence:** Read.
- **Problem:** every cache-miss query binds a new UDP socket and allocates and zeroes a 65,535-byte buffer. At ISP load this is large CPU and memory churn (4096 in flight is about 256 MB of buffers). Identical in-flight queries are not coalesced, so a popular expiring name sends many duplicate queries to Unbound.
- **Suggested fix:** a small pool of connected sockets (or one socket with ID demux), a stack or pooled 4 KB-ish buffer (grow only on demand), and single-flight per cache key.

### HI-11 Edge: corrupt or missing snapshot at startup means a full outage
- **Location:** `edge/src/main.rs` (`load_initial_snapshot`).
- **Confidence:** Read.
- **Problem:** on any load error the edge starts with an **empty snapshot**, so every client gets `REFUSED`. The Go side keeps a `.bak`, but the edge never tries it. This conflicts with invariant 2 (control plane restarts must never drop DNS).
- **Suggested fix:** try the previous good snapshot (`.bak` or last-known-good link) before falling back to empty, and surface the condition in IPC stats and alerts.

### HI-12 Edge: telemetry drain holds the ring lock and causes drops; no priority for important events
- **Location:** `edge/src/telemetry.rs:96-103` (`drain`), `try_push` at about `:78`.
- **Confidence:** Read.
- **Problem:** `drain` holds the mutex while collecting up to 65,536 events; `try_push` uses `try_lock`, so every event arriving in that window is counted as dropped. The ring has no priority, so blocked and SERVFAIL events (which `AGENTS.md` invariant 7 wants kept at 100%) are dropped like any other. `dropped_events` is cumulative, so the Go side must handle the counter resetting when the edge restarts (**Verify** in `internal/telemetry`).
- **Suggested fix:** swap the queue with an empty one under the lock (`mem::take`) and process outside; use a sharded or lock-free ring; keep a small separate priority queue for blocked/SERVFAIL/REFUSED.

### HI-13 Cluster membership data trust (join)
- **Location:** `internal/cluster/join.go`, `internal/cluster/token.go`.
- **Confidence:** Read.
- **Problem:** the joiner chooses its own `node_id` with no uniqueness check, and `UpsertPeer` overwrites an existing peer. `ConsumeJoinToken` burns a use before the CSR is signed and does not roll back on failure. `advertise_addr` is joiner-controlled and then dialed by every other node (blind SSRF and port-scan primitive).
- **Suggested fix:** reject existing IDs, consume the token after success (or make it a transaction), validate and restrict `advertise_addr`.

---

## 3. Medium

### Control plane: API and auth

| ID | Location | Problem | Suggested fix |
| --- | --- | --- | --- |
| ME-01 | `internal/api/auth_handlers.go` `handleAuthSetup` | Unauthenticated, guarded only by an in-process mutex. A freshly joined node whose users have not replicated yet can be set up locally. No password policy (any non-empty password). | Refuse setup when the node is clustered; add a minimum password policy. |
| ME-02 | actor header (HMAC) | Not bound to method, path or body, so it is replayable within its 30s window. Same secret as JWT. | Bind to request digest, use a separate key, add nonce. |
| ME-03 | many handlers | Raw `err.Error()` returned to clients (SQL errors, peer addresses via the proxy error handler). | Map to stable error codes, log details server-side. |
| ME-04 | server wiring | No security headers seen (CSP, `X-Frame-Options`, HSTS, `nosniff`) and no Origin/CSRF check on mutating calls; only `SameSite=Lax`. | Add a header middleware and Origin check. **Verify** with a grep for headers first. |
| ME-05 | `recordAudit` | Swallows errors, uses the request context, and does not record the source IP. | Log failures, record client IP, use a detached context. |
| ME-06 | `handleCreateJoinToken` | No cap on TTL or max uses. | Enforce upper bounds. |
| ME-07 | `cmd/deka-dns` `reset-admin --password` | Password visible in the process list and shell history. | Read from stdin or a prompt. |
| ME-08 | `handleLocalWSPing` | No `SetReadLimit` and no deadlines (memory and idle-connection DoS). | Add limit, deadlines and a pong handler. |
| ME-09 | telemetry handlers | The lowest role (viewer) can export raw query logs with client IPs and live-stream them. Privacy and compliance exposure. | Restrict to operator/admin and audit exports. |
| ME-10 | peer `ReverseProxy` transport | No `ResponseHeaderTimeout`; a hung peer holds the proxied request. | Add timeouts. |
| ME-11 | `internal/api` | `handlePutPolicy` has no optimistic concurrency, so edits silently overwrite (lost update). | Add `If-Match`/version check. |

### Control plane: cluster and PKI

| ID | Location | Problem | Suggested fix |
| --- | --- | --- | --- |
| ME-12 | `upsertSelfPeer` | On restart it sets `Deleted=false` with a bumped Lamport, so a peer the admin deleted comes back. | Respect a tombstone; require re-join. |
| ME-13 | `runJoin` / `JoinCluster` | No guard against an already-initialized data dir; PKI and node meta are overwritten, and a partial failure leaves a half-joined node (`missing node_id`). | Refuse if initialized; write atomically, then mark complete. |
| ME-14 | `ensureNodeIdentity` | `ca.crt` (the marker) is written before the other files, so a crash leaves a permanently broken state. `writeFileWithPerm` is not atomic and writes before chmod on existing files. | Temp file + chmod + rename; write the marker last. |
| ME-15 | `AdvanceLamport` | Accepts any remote value; near `MaxInt64`, `cur+1` wraps and breaks LWW. | Clamp and reject absurd jumps. |
| ME-16 | `mergeUsers` | Silently deletes an active user on a username collision. The last-admin check is local, so concurrent demotions on two nodes can leave zero admins. | Deterministic conflict rule; guard in merge. |
| ME-17 | gossip heartbeat | Every 10s per peer it sends full state (users with hashes, all policy payloads, 500 audit rows). The receiver does one insert per audit row under `mergeMu` without a transaction (partial merges). `NewPeerTransport` is rebuilt per peer per heartbeat (CA parse, key pair, fresh TLS handshake). | Delta gossip by Lamport watermark, batch in a transaction, cache transports. |
| ME-18 | `pki.NewSNITLSConfig` | UI config allows TLS 1.2. No certificate rotation or renewal code exists, so the 5-year expiry will break the cluster. `SignNodeCSR` copies non-internal SANs/IPs from the CSR without validation. | Set TLS 1.3 minimum where possible, add rotation, whitelist SANs. |
| ME-19 | `advertise_addr` default | Falls back to `127.0.0.1:port` when bound to `0.0.0.0`, a silent misconfiguration. | Fail with a clear error. |

### Control plane: syncer, telemetry, storage

| ID | Location | Problem | Suggested fix |
| --- | --- | --- | --- |
| ME-20 | `internal/syncer` `LoadDomains` | Loads all 3M+ domains into a `[]string` (about 150-250 MB) and rewrites the full snapshot, plus a backup copy, on every change. | Stream into the encoder; skip rewrite when the content hash is unchanged. |
| ME-21 | `internal/telemetry/aggregator.go` | Top-K is first-come-first-served, not true top-K. A random-subdomain attack fills the 50k slots and sends all legitimate domains to `__other__` for that hour. Future timestamps (up to +24h) can advance `latestHourTS` and prune seen-sets early. | Space-saving / count-min sketch; clamp timestamps. |
| ME-22 | `StreamHub` / WebSocket | No cap on subscribers per node; each evaluates glob filters (backtracking) on every event. | Per-user and global caps; compile filters once; linear-time matcher. |
| ME-23 | telemetry pipeline | The drain loop caps around 8x2048 events per 250 ms (about 65k eps), below an ISP peak; the edge ring will drop. | Raise throughput or batch size; expose the drop rate in the UI. |
| ME-24 | `query_events` | Indexed only on `ts`, `domain+ts`, `action+ts` (`003_telemetry_alerts.sql`). `LIKE '%x%'` on domain/client IP forces full scans; `COUNT(*)` on every page; `OFFSET` paging is O(n^2) and unstable. | Add `client_ip` and `rcode`/`qtype` indexes, keyset pagination, cached or approximate counts. |
| ME-25 | cluster merge/export | Per-node top-N merge is approximate and silently truncates beyond `maxClusterFetchLimit`; exports load all rows in memory. | Stream, document the approximation. |
| ME-26 | `komdigi` poll loop (`cmd/deka-dns/main.go`) | Ticks every 1s and reads SQLite plus unmarshals JSON each second. | Event-driven or a 15-30s tick. |
| ME-27 | systemd units | No `User=`, no sandboxing (`NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`), no ordering. The DB (holds `jwt_secret` and password hashes) permissions depend on umask. | Harden units; set DB mode 0600 explicitly. |
| ME-28 | no per-key policy limits | Policy size and count are unbounded, so the DB grows via gossip. | Size and count limits. |

### Provisioner and other Go

| ID | Location | Problem | Suggested fix |
| --- | --- | --- | --- |
| ME-29 | `internal/provisioner/ssh_client.go` | Trust-on-first-use host key when no fingerprint is supplied. `syncBuffer` is unbounded (remote output can grow memory). Context cancel leaves a goroutine until `done`. `DownloadFile` with `maxBytes <= 0` does an unbounded `ReadAll`. `Run` relies on callers to `ShellQuote`. | Require or display the fingerprint, cap buffers, make `maxBytes` mandatory. |
| ME-30 | `internal/unbound/manager.go` | `m.mu` is held across external commands and the probe, blocking other applies. Config and staging files are 0644. | Narrow the critical section; 0640. |
| ME-31 | `internal/blockpage/server.go` | `generateLocalTLSConfig` creates a 10-year self-signed cert with `DNSNames: ["*"]` (not a valid wildcard) and TLS 1.2 minimum; per-request template execution with no output cap if admin-supplied template is heavy. `sanitizeCSS` strips only `</style` and `<script`. | Document or cap; consider a stricter CSS allowlist. Low exploitability (admin-only input). |

### Edge (Rust)

| ID | Location | Problem | Suggested fix |
| --- | --- | --- | --- |
| ME-32 | `edge/src/pipeline.rs:277` vs `:340` | Full `Message::from_vec` parse and allocations happen **before** RRL. A flood from an over-limit IP still costs a full parse per packet. | Run the RRL check first (it needs only the source IP); parse lazily only for slip. |
| ME-33 | `edge/src/pipeline.rs:681-709` | `record_telemetry` builds a `QueryEvent` with 6 `String` allocations and a `to_string()` for every query, even when the ring is full or contended (the attack case). Also `qtype_str` and `norm_qname` allocate per query. | Check capacity first or push a compact struct; intern group names. |
| ME-34 | `edge/src/cache.rs:133-151` | When a shard is full, every insert of a new key does a full `retain` scan and then repeated `min_by_key` scans under the shard mutex (shard of about 3k entries). Latency spikes on the hot path. | Real LRU/CLOCK with O(1) eviction, or batched eviction. |
| ME-35 | `edge/src/rrl.rs:284-323` | Under a spoofed-IP flood, every new key in a full shard triggers `retain` (O(4096)) under the shard lock, and an eviction allocates a vector of all entries. Evicting the oldest 1/8 also resets limits for abusive IPs. | Amortize cleanup (time-based sweep), cap per-shard work. |
| ME-36 | `edge/src/server.rs:105`, `:118`, `:165` | One UDP receive loop on one socket (single-core receive limit), a `to_vec()` and a task spawn per packet. `tracing::warn!` fires **per dropped packet** when limits are hit, so a flood becomes a log flood. | `SO_REUSEPORT` with N sockets, buffer reuse, rate-limited logging. |
| ME-37 | `edge/src/server.rs:20` and TCP loop | 1024 global TCP slots, no per-IP limit, and no maximum connection lifetime or queries per connection. A client sending one query every 9s holds a slot forever. | Per-IP cap, max lifetime, max queries per connection. |
| ME-38 | `edge/src/pipeline.rs:323-337` | NOTIMP and FORMERR responses are sent to any source before RRL, so they are not rate limited. Reverse zones answer any source IP by design (SOA, NS with glue), which is a reflection surface limited only by RRL on a spoofable address. | Apply RRL earlier (ME-32); keep reverse answers small. |
| ME-39 | `edge/src/pipeline.rs:545-553` | The staleness guard (`ptr_eq` plus epoch) is checked before `cache.insert`, but a reload can complete between the check and the insert, leaving a pre-reload entry in the new cache until its TTL. Blocked domains are unaffected because blocking runs before the cache lookup. | Insert under an epoch check inside the shard, or store the epoch in the entry. Low impact. |
| ME-40 | `edge/src/cache.rs` / `pipeline.rs` | The cached wire is the upstream answer including its OPT record, keyed only by the DO bit. A non-EDNS client may be served a response containing OPT. | **Verify** in `rewrite_cached_wire`; strip or add OPT per request. |
| ME-41 | `edge/src/ipc.rs` | Snapshot reload reads the whole payload (up to 512 MiB) into memory, then decodes while the previous snapshot is still live (about 2x peak). No per-connection idle timeout or connection limit on the IPC socket (local root only). | Stream from file with a size check; add idle timeout. |
| ME-42 | docs vs code | `AGENTS.md` mentions optional DoT on `:853`, but `edge/src/server.rs` has no TLS listener. | **Verify**; either implement or update the docs. |

---

## 4. Low / Info

| ID | Area | Note |
| --- | --- | --- |
| LO-01 | Go | `cleanPeerHost` is duplicated in 3 places and `newUUIDv4` in 5 places. Consolidate. |
| LO-02 | Go store | `ErrNotFound = sql.ErrNoRows` aliasing hides which layer produced it. |
| LO-03 | Go cluster | `advertise_addr` and joiner node-ID validation is weak (only whitespace, `/` and `.` rejected). |
| LO-04 | Go SPA | `handleSPA` builds `http.FileServerFS` per request and sets no cache headers; hashed assets could be `immutable`. |
| LO-05 | Go edge snapshot | The snapshot is written with temp+fsync+rename, but the directory is not fsynced afterwards. Files are created 0600, which matters if the edge ever runs as a non-root user. |
| LO-06 | Go webhook | `ForceAttemptHTTP2` with env proxies when `allowPrivate`; confirm intended. Secrets in URLs are redacted in errors (good). |
| LO-07 | Rust RRL | `slip_counter` is global, so slip fairness is across all clients, not per client. |
| LO-08 | Rust trie | `expect("label table overflow")` and similar are builder-side only; acceptable, but a snapshot with more than 2^32 labels would panic the reload thread (caught by `spawn_blocking`). |
| LO-09 | Rust upstream | `forward` accepts the first response with matching ID and QR but does not compare the question section. Low risk on loopback. |
| LO-10 | Frontend | `AccessedDomains.tsx`: `setLiveRows((prev) => [row, ...prev].slice(...))` copies the array and re-renders per message; batch with `requestAnimationFrame` at high `max_per_sec`. |
| LO-11 | Frontend | `App.tsx:180` polls cluster state every 15s per open tab (a fan-out to all peers). Consider backoff when the tab is hidden. |
| LO-12 | Frontend | No auto-reconnect on live stream close (manual only); acceptable, but note for UX. |
| LO-13 | Deploy | `deka-lab.sh` is untracked; commit it (only under the owner's git identity, no AI trailer, per `AGENTS.md`). |
| LO-14 | Docs | `AGENTS.md` paths point to `/home/dhedhy/...`, which does not exist on this machine. |

---

## 5. Checked and found sound (keep these when refactoring)

- **Webhook SSRF guard:** dial-time IP checks, redirect handling and URL redaction in `internal/alerts/webhook.go`.
- **Dig diagnostic:** the target server is the fixed local edge address (`EdgeDNSAddr`), not user input, so it is not an SSRF or amplification vector. Domain and qtype are validated.
- **Block page rendering:** `html/template` auto-escaping, URL sanitizers for logo, website, WhatsApp and email, and server timeouts set.
- **Snapshot loader (Rust):** size caps (512 MiB payload, 64 MiB meta), SHA-256 check, capped decompression, trailing-byte check.
- **IPC socket (Rust):** directory 0700, socket 0600, refuses to remove a non-socket path, bounded request line (64 KiB), bounded drain (65,536).
- **Atomic writes:** temp file, fsync and rename for the snapshot and Komdigi bundles.
- **Provisioner secrets:** redaction of credentials in logs (`redactSecrets`) and RAM-only handling.
- **Frontend:** no `dangerouslySetInnerHTML`, `eval` or `innerHTML`; tokens are not stored in `localStorage`; WebSocket and chart cleanup is present.
- **Zero open resolver:** policy lookup precedes any recursion, with `REFUSED` for unlisted sources (also observed in the Docker lab traffic test).

---

## 6. Not yet audited (limits of this pass)

- Go: `internal/rpz/importer.go`, `internal/alerts/{evaluator,rules}.go`, `internal/provisioner/{jobs,provisioner,preflight}.go` (only grepped), `internal/reverse/*`, `internal/telemetry/sampler.go`, most of `internal/store/telemetry_store.go` SQL, `internal/api/alerts_handlers.go`.
- Rust: `edge/src/policy.rs` lookup structure, `reverse.rs` PTR parsing, `trie.rs` lookup, `pipeline.rs` response builders (`build_override_response`, `synthesize_block_response`) beyond the packet path. The invariant 6 behavior (AAAA/HTTPS/SVCB NODATA) was exercised by the lab test but not code-reviewed line by line.
- Frontend: component-level review (grep-level only).
- Dynamic checks: `cargo` gates, `npm` gates, `go test -race` result, fuzzing of the wire parser and snapshot decoder, load testing.

## 7. Suggested fix order

1. **Security core (CR-01, CR-02, HI-05, HI-06, HI-04, HI-13):** key distribution, revocation, login throttling, session revocation, server timeouts.
2. **Correctness of sync (HI-01, HI-02, HI-03, ME-16, ME-12):** validate policies, fix versioning, make apply atomic.
3. **Edge resilience (HI-09, HI-11, HI-12, ME-32 to ME-37):** upstream isolation, snapshot fallback, telemetry ring, RRL before parse.
4. **Leaks and memory (HI-08, ME-20, ME-29):** zone transfer, snapshot build, SSH buffers.
5. **Performance (HI-07, HI-10, ME-17, ME-24, ME-26):** DB connections, upstream sockets, gossip deltas, indexes.
6. **Hardening and cleanup (remaining Medium and Low).**

Each item should be fixed with a failing test first, and the Go, Rust and frontend gates run and their output observed before it is called done.
