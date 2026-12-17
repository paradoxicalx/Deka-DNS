use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

use ahash::AHashMap;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::cache::{CacheKey, L1Cache};
use crate::policy::{CompiledSubnetPolicy, PolicyTable};
use crate::reverse::ReverseEngine;
use crate::rrl::{RrlDecision, RrlLimiter};
use crate::snapshot::{
    BlockAction, LocalOverrideSpec, RrlConfig, SnapshotMeta, load_snapshot_file,
};
use crate::telemetry::{EdgeStatsSnapshot, QueryEvent, TelemetryRing};
use crate::trie::{NO_RULE, SuffixTrie, SuffixTrieBuilder};
use crate::upstream::UpstreamClient;

const MAX_CACHE_TTL_SECS: u32 = 86_400;
const SERVE_STALE_TTL_SECS: u32 = 5;
const MAX_CNAME_CHASE_DEPTH: usize = 4;

/// Immutable, pre-compiled snapshot of all policies, tries, reverse zones, and overrides
/// swapped atomically via `ArcSwap` on control-plane reload.
#[derive(Debug, Clone)]
pub struct CompiledSnapshot {
    pub version: u64,
    pub komdigi_serial: u32,
    pub rpz_domain_count: usize,
    pub rrl: RrlConfig,
    pub reverse: ReverseEngine,
    pub policies: PolicyTable,
    pub local_overrides: AHashMap<String, LocalOverrideSpec>,
    pub global_whitelist: SuffixTrie,
    pub custom_blocklist: SuffixTrie,
    pub custom_block_actions: Vec<Option<BlockAction>>,
    pub komdigi_rpz: SuffixTrie,
    pub default_block_ipv4: Option<Ipv4Addr>,
    pub default_block_ipv6: Option<Ipv6Addr>,
    pub block_ttl: u32,
}

impl CompiledSnapshot {
    /// Creates an empty snapshot with no policies, reverse zones, or blocklists.
    pub fn empty() -> Self {
        Self {
            version: 0,
            komdigi_serial: 0,
            rpz_domain_count: 0,
            rrl: RrlConfig::default(),
            reverse: ReverseEngine::empty(),
            policies: PolicyTable::empty(),
            local_overrides: AHashMap::new(),
            global_whitelist: SuffixTrie::empty(),
            custom_blocklist: SuffixTrie::empty(),
            custom_block_actions: Vec::new(),
            komdigi_rpz: SuffixTrie::empty(),
            default_block_ipv4: None,
            default_block_ipv6: None,
            block_ttl: 60,
        }
    }

    /// Streams, verifies, and compiles a binary `.bin` snapshot file off the hot path.
    pub fn from_snapshot_file(path: &Path) -> Result<Self, String> {
        let mut rpz_builder = SuffixTrieBuilder::new();
        let mut idx: u32 = 0;
        let (header, meta, _count) = load_snapshot_file(path, |domain| {
            if idx < NO_RULE {
                rpz_builder.insert(domain, idx);
                idx += 1;
            }
        })
        .map_err(|e| e.to_string())?;

        Self::from_parts(
            header.snapshot_version,
            header.komdigi_serial,
            meta,
            rpz_builder,
        )
    }

    /// Compiles metadata and an already-populated Komdigi RPZ trie builder into a [`CompiledSnapshot`].
    pub fn from_parts(
        version: u64,
        komdigi_serial: u32,
        meta: SnapshotMeta,
        rpz_builder: SuffixTrieBuilder,
    ) -> Result<Self, String> {
        let reverse = ReverseEngine::compile(&meta.reverse_zones)?;
        let policies = PolicyTable::compile(&meta.subnet_policies)?;
        for spec in &meta.subnet_policies {
            if let BlockAction::Cname(target) = &spec.block_action {
                parse_fqdn_name(target, "subnet policy CNAME target")?;
            }
        }

        let default_block_ipv4 =
            parse_opt_ipv4(meta.default_block_ipv4.as_deref(), "default_block_ipv4")?;
        let default_block_ipv6 =
            parse_opt_ipv6(meta.default_block_ipv6.as_deref(), "default_block_ipv6")?;

        let mut local_overrides = AHashMap::with_capacity(meta.local_overrides.len());
        for spec in meta.local_overrides {
            let parsed_name = parse_fqdn_name(&spec.name, "local_override name")?;
            let key = normalize_domain_str(&parsed_name.to_ascii());
            if spec.cname.is_some()
                && (!spec.a.is_empty() || !spec.aaaa.is_empty() || !spec.txt.is_empty())
            {
                return Err(format!(
                    "local_override for {key} cannot combine CNAME with A, AAAA, or TXT records"
                ));
            }
            for raw in &spec.a {
                raw.trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|e| format!("invalid local_override A {raw:?} for {key}: {e}"))?;
            }
            for raw in &spec.aaaa {
                raw.trim()
                    .parse::<Ipv6Addr>()
                    .map_err(|e| format!("invalid local_override AAAA {raw:?} for {key}: {e}"))?;
            }
            if let Some(raw_cname) = &spec.cname {
                parse_fqdn_name(raw_cname, "local_override CNAME")?;
            }
            for raw_txt in &spec.txt {
                if raw_txt.len() > 255 {
                    return Err(format!("local_override TXT exceeds 255 bytes for {key}"));
                }
            }
            local_overrides.insert(key, spec);
        }

        let mut wl_builder = SuffixTrieBuilder::new();
        for (idx, domain) in meta.whitelist_domains.iter().enumerate() {
            let rule_id = u32::try_from(idx)
                .ok()
                .filter(|&id| id != NO_RULE)
                .unwrap_or(1);
            wl_builder.insert(domain, rule_id);
        }
        let global_whitelist = wl_builder.build();

        let mut cb_builder = SuffixTrieBuilder::new();
        let mut custom_block_actions = Vec::with_capacity(meta.custom_blocklist.len());
        for rule in meta.custom_blocklist {
            let rule_id = u32::try_from(custom_block_actions.len())
                .map_err(|_| "custom_blocklist exceeds u32 rule limit".to_string())?;
            if rule_id == NO_RULE {
                return Err("custom_blocklist exceeds u32 rule limit".into());
            }
            if let Some(BlockAction::Cname(target)) = &rule.action {
                parse_fqdn_name(target, "custom_blocklist CNAME target")?;
            }
            cb_builder.insert(&rule.domain, rule_id);
            custom_block_actions.push(rule.action);
        }
        let custom_blocklist = cb_builder.build();

        let komdigi_rpz = rpz_builder.build();
        let rpz_domain_count = komdigi_rpz.len();

        Ok(Self {
            version,
            komdigi_serial,
            rpz_domain_count,
            rrl: meta.rrl,
            reverse,
            policies,
            local_overrides,
            global_whitelist,
            custom_blocklist,
            custom_block_actions,
            komdigi_rpz,
            default_block_ipv4,
            default_block_ipv6,
            block_ttl: meta.block_ttl,
        })
    }
}

/// Summary returned after a successful atomic snapshot reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadResult {
    pub snapshot_version: u64,
    pub komdigi_serial: u32,
    pub rpz_domain_count: usize,
    pub reload_ms: u64,
}

/// Point-in-time operational stats snapshot combining active metadata and telemetry counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullEdgeStats {
    pub snapshot_version: u64,
    pub komdigi_serial: u32,
    pub rpz_domain_count: usize,
    pub cache_entries: usize,
    pub counters: EdgeStatsSnapshot,
}

/// Core 9-step deterministic DNS data-plane runtime.
#[derive(Debug)]
pub struct EdgeRuntime {
    snapshot: ArcSwap<CompiledSnapshot>,
    cache_epoch: AtomicU64,
    rrl: RrlLimiter,
    upstream: UpstreamClient,
    /// Bounds queries concurrently waiting on Unbound. It is deliberately smaller than the server's
    /// packet-task limit, so a slow or attacked upstream can never occupy every task slot and
    /// starve answers that need no upstream (cache hits, blocked domains, reverse zones, REFUSED).
    upstream_slots: Semaphore,
    cache: L1Cache,
    telemetry: Arc<TelemetryRing>,
}

/// Default number of queries allowed to wait on Unbound at the same time.
pub const DEFAULT_MAX_UPSTREAM_INFLIGHT: usize = 1024;

impl EdgeRuntime {
    /// Creates a new [`EdgeRuntime`] with an initial compiled snapshot, upstream client,
    /// profile-partitioned L1 cache, and non-blocking telemetry ring.
    pub fn new(
        initial: CompiledSnapshot,
        upstream: UpstreamClient,
        cache: L1Cache,
        telemetry: Arc<TelemetryRing>,
    ) -> Self {
        let rrl = RrlLimiter::new(initial.rrl.clone());
        Self {
            snapshot: ArcSwap::from_pointee(initial),
            cache_epoch: AtomicU64::new(0),
            rrl,
            upstream,
            upstream_slots: Semaphore::new(DEFAULT_MAX_UPSTREAM_INFLIGHT),
            cache,
            telemetry,
        }
    }

    /// Overrides how many queries may wait on Unbound concurrently.
    #[must_use]
    pub fn with_max_upstream_inflight(mut self, max: usize) -> Self {
        self.upstream_slots = Semaphore::new(max);
        self
    }

    /// Compiles a new snapshot off the hot path, atomically swaps it in, updates RRL config,
    /// and flushes the L1 cache so stale answers cannot outlive policy changes.
    pub fn reload_snapshot(&self, path: &Path) -> Result<ReloadResult, String> {
        let start = Instant::now();
        let compiled = CompiledSnapshot::from_snapshot_file(path)?;
        let result = ReloadResult {
            snapshot_version: compiled.version,
            komdigi_serial: compiled.komdigi_serial,
            rpz_domain_count: compiled.rpz_domain_count,
            reload_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        let rrl_cfg = compiled.rrl.clone();
        self.snapshot.store(Arc::new(compiled));
        self.rrl.update_config(rrl_cfg);
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.flush();
        Ok(result)
    }

    /// Builds the truncated "slip" reply that lets a legitimate client behind a rate-limited
    /// address retry over TCP. The packet is only parsed here, on the rare slip path; anything
    /// that does not parse into a plain query with a question is dropped instead of answered.
    fn rrl_slip_response(&self, wire: &[u8], client_ip: IpAddr, start: Instant) -> Option<Vec<u8>> {
        let msg = Message::from_vec(wire).ok()?;
        if msg.metadata.message_type != MessageType::Query || msg.metadata.op_code != OpCode::Query
        {
            return None;
        }
        let query = msg.queries.first()?;
        let mut resp = Message::response(msg.metadata.id, OpCode::Query);
        resp.metadata.truncation = true;
        resp.metadata.recursion_desired = msg.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = ResponseCode::NoError;
        resp.add_query(query.clone());
        self.record_telemetry(
            client_ip,
            "",
            &normalize_domain_str(&query.name().to_ascii()),
            &query.query_type().to_string(),
            "NOERROR",
            "rrl_slip",
            "rrl",
            start,
            false,
        );
        resp.to_vec().ok()
    }

    /// Executes the strict 9-step DNS packet pipeline.
    ///
    /// Returns `None` only when `wire` is shorter than 12 bytes, is a non-query DNS message,
    /// or is dropped by ingress RRL.
    pub async fn handle_packet(
        &self,
        wire: &[u8],
        client_ip: IpAddr,
        is_tcp: bool,
    ) -> Option<Vec<u8>> {
        if wire.len() < 12 || (wire[2] & 0x80) != 0 {
            return None;
        }
        let start = Instant::now();
        self.telemetry.inc_total_queries();

        let raw_id = u16::from_be_bytes([wire[0], wire[1]]);
        let raw_rd = (wire[2] & 0x01) != 0;

        // Step 2 (runs first): Ingress RRL / Anti-DDoS. It only needs the source address, so an
        // over-limit client costs one token-bucket lookup instead of a full wire parse, and
        // FORMERR/NOTIMP replies are rate limited like every other answer.
        match self.rrl.check(client_ip, is_tcp, start) {
            RrlDecision::Drop => {
                self.telemetry.inc_rrl_drop();
                return None;
            }
            RrlDecision::SlipTruncate => {
                self.telemetry.inc_rrl_slip();
                return self.rrl_slip_response(wire, client_ip, start);
            }
            RrlDecision::Allow => {}
        }

        // Step 1: Wire Parse
        let msg = match Message::from_vec(wire) {
            Ok(m) => m,
            Err(_) => {
                let resp = error_response(raw_id, raw_rd, None, ResponseCode::FormErr, false);
                self.record_telemetry(
                    client_ip,
                    "",
                    "",
                    "",
                    "FORMERR",
                    "formerr",
                    "wire_parse",
                    start,
                    false,
                );
                return resp.to_vec().ok();
            }
        };

        if msg.metadata.message_type != MessageType::Query {
            return None;
        }

        let req_id = msg.metadata.id;
        let req_rd = msg.metadata.recursion_desired;
        let cacheable_query = req_rd && !msg.metadata.checking_disabled;
        let udp_max = usize::from(msg.max_payload().clamp(512, 65_507));
        let Some(query) = msg.queries.first() else {
            let resp = error_response(req_id, req_rd, None, ResponseCode::FormErr, false);
            self.record_telemetry(
                client_ip,
                "",
                "",
                "",
                "FORMERR",
                "formerr",
                "wire_parse",
                start,
                false,
            );
            return resp.to_vec().ok();
        };

        let norm_qname = normalize_domain_str(&query.name().to_ascii());
        let qtype_str = query.query_type().to_string();

        if msg.metadata.op_code != OpCode::Query {
            let resp = error_response(req_id, req_rd, Some(query), ResponseCode::NotImp, false);
            self.record_telemetry(
                client_ip,
                "",
                &norm_qname,
                &qtype_str,
                "NOTIMP",
                "refuse",
                "wire_parse",
                start,
                false,
            );
            return resp.to_vec().ok();
        }

        let snap = self.snapshot.load_full();
        let epoch_before = self.cache_epoch.load(Ordering::Acquire);

        // Step 3: Authoritative Reverse DNS Check (answers AA=1 for ANY source IP)
        if let Some(rev_msg) = snap.reverse.resolve(query, req_id, req_rd) {
            self.telemetry.inc_reverse_auth_hit();
            let rcode_str = format_rcode(rev_msg.metadata.response_code);
            self.record_telemetry(
                client_ip,
                "",
                &norm_qname,
                &qtype_str,
                &rcode_str,
                "reverse_auth",
                "reverse",
                start,
                false,
            );
            let out_wire = rev_msg.to_vec().ok()?;
            return maybe_truncate_udp(out_wire, query, req_id, req_rd, is_tcp, udp_max);
        }

        // Step 4: Client Subnet Policy Lookup (Zero Open Resolver)
        let Some(policy) = snap.policies.lookup(client_ip) else {
            self.telemetry.inc_refused();
            let resp = error_response(req_id, req_rd, Some(query), ResponseCode::Refused, false);
            self.record_telemetry(
                client_ip,
                "",
                &norm_qname,
                &qtype_str,
                "REFUSED",
                "refuse",
                "policy",
                start,
                false,
            );
            return resp.to_vec().ok();
        };
        if !policy.allow_recursion {
            self.telemetry.inc_refused();
            let resp = error_response(req_id, req_rd, Some(query), ResponseCode::Refused, false);
            self.record_telemetry(
                client_ip,
                &policy.group_name,
                &norm_qname,
                &qtype_str,
                "REFUSED",
                "refuse",
                "policy",
                start,
                false,
            );
            return resp.to_vec().ok();
        }

        let dnssec_ok = msg.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);

        // Step 5: Local Overrides
        if let Some(ovr) = snap.local_overrides.get(&norm_qname) {
            let mut resp = build_override_response(query, req_id, req_rd, ovr);
            if ovr.cname.is_some()
                && let Some(RData::CNAME(CNAME(target))) =
                    resp.answers.first().map(|r| r.data.clone())
            {
                self.chase_cname_target(
                    &mut resp,
                    &norm_qname,
                    target,
                    query.query_type(),
                    req_rd,
                    cacheable_query,
                    dnssec_ok,
                    policy,
                    &snap,
                    epoch_before,
                    start,
                )
                .await;
            }
            let rcode_str = format_rcode(resp.metadata.response_code);
            self.record_telemetry(
                client_ip,
                &policy.group_name,
                &norm_qname,
                &qtype_str,
                &rcode_str,
                "override",
                "local_override",
                start,
                false,
            );
            let out_wire = resp.to_vec().ok()?;
            return maybe_truncate_udp(out_wire, query, req_id, req_rd, is_tcp, udp_max);
        }

        // Step 6: RPZ / Filtering Engine
        if policy.filtering_enabled
            && snap.global_whitelist.lookup(&norm_qname).is_none()
            && policy.whitelist.lookup(&norm_qname).is_none()
        {
            let matched_block = if let Some(rule_id) = snap.custom_blocklist.lookup(&norm_qname) {
                let action = snap
                    .custom_block_actions
                    .get(rule_id as usize)
                    .and_then(|a| a.as_ref())
                    .unwrap_or(&policy.block_action);
                self.telemetry.inc_blocked_custom();
                Some((action, "custom"))
            } else if snap.komdigi_rpz.lookup(&norm_qname).is_some() {
                self.telemetry.inc_blocked_komdigi();
                Some((&policy.block_action, "komdigi_rpz"))
            } else {
                None
            };

            if let Some((action, rule_source)) = matched_block {
                let mut resp =
                    synthesize_block_response(query, req_id, req_rd, action, policy, &snap);
                if matches!(action, BlockAction::Cname(_))
                    && let Some(RData::CNAME(CNAME(target))) =
                        resp.answers.first().map(|r| r.data.clone())
                {
                    self.chase_cname_target(
                        &mut resp,
                        &norm_qname,
                        target,
                        query.query_type(),
                        req_rd,
                        cacheable_query,
                        dnssec_ok,
                        policy,
                        &snap,
                        epoch_before,
                        start,
                    )
                    .await;
                }
                let rcode_str = format_rcode(resp.metadata.response_code);
                self.record_telemetry(
                    client_ip,
                    &policy.group_name,
                    &norm_qname,
                    &qtype_str,
                    &rcode_str,
                    "block",
                    rule_source,
                    start,
                    false,
                );
                let out_wire = resp.to_vec().ok()?;
                return maybe_truncate_udp(out_wire, query, req_id, req_rd, is_tcp, udp_max);
            }
        }

        // Step 7: L1 Hot Cache (profile-partitioned; bypassed for RD=0 and CD=1 queries)
        let cache_key = CacheKey::new(
            policy.policy_profile,
            &norm_qname,
            u16::from(query.query_type()),
            dnssec_ok,
        );

        if cacheable_query && let Some(hit) = self.cache.get(&cache_key, start) {
            self.telemetry.inc_cache_hit();
            let (out_wire, rcode_str) =
                rewrite_cached_wire(&hit.wire, req_id, hit.remaining_ttl, msg.edns.is_some());
            self.record_telemetry(
                client_ip,
                &policy.group_name,
                &norm_qname,
                &qtype_str,
                &rcode_str,
                "allow",
                "l1_cache",
                start,
                true,
            );
            return maybe_truncate_udp(out_wire, query, req_id, req_rd, is_tcp, udp_max);
        }

        // Step 8: Forward to Unbound (+ serve-stale fallback on upstream error/timeout)
        self.telemetry.inc_cache_miss();
        // Never queue for an upstream slot: when Unbound is saturated, answer from stale cache or
        // SERVFAIL right away instead of piling up tasks that would crowd out local answers.
        let Ok(_upstream_permit) = self.upstream_slots.try_acquire() else {
            return self.handle_upstream_failure(
                &cache_key,
                cacheable_query,
                query,
                req_id,
                req_rd,
                is_tcp,
                udp_max,
                msg.edns.is_some(),
                client_ip,
                &policy.group_name,
                &norm_qname,
                &qtype_str,
                start,
            );
        };
        match self.upstream.forward(wire).await {
            Ok(resp_wire) => match Message::from_vec(&resp_wire) {
                Ok(resp_msg) => {
                    let rcode = resp_msg.metadata.response_code;
                    let rcode_str = format_rcode(rcode);
                    if cacheable_query
                        && (rcode == ResponseCode::NoError || rcode == ResponseCode::NXDomain)
                    {
                        let min_ttl = resp_msg
                            .answers
                            .iter()
                            .chain(resp_msg.authorities.iter())
                            .map(|r| r.ttl)
                            .min()
                            .unwrap_or(0)
                            .min(MAX_CACHE_TTL_SECS);
                        if min_ttl > 0
                            && Arc::ptr_eq(&snap, &self.snapshot.load())
                            && epoch_before == self.cache_epoch.load(Ordering::Acquire)
                        {
                            self.cache.insert(
                                cache_key,
                                resp_wire.clone(),
                                min_ttl,
                                Instant::now(),
                            );
                        }
                    }
                    let action = if rcode == ResponseCode::ServFail {
                        self.telemetry.inc_servfail();
                        "servfail"
                    } else {
                        "allow"
                    };
                    self.record_telemetry(
                        client_ip,
                        &policy.group_name,
                        &norm_qname,
                        &qtype_str,
                        &rcode_str,
                        action,
                        "unbound",
                        start,
                        false,
                    );
                    maybe_truncate_udp(resp_wire, query, req_id, req_rd, is_tcp, udp_max)
                }
                Err(_) => self.handle_upstream_failure(
                    &cache_key,
                    cacheable_query,
                    query,
                    req_id,
                    req_rd,
                    is_tcp,
                    udp_max,
                    msg.edns.is_some(),
                    client_ip,
                    &policy.group_name,
                    &norm_qname,
                    &qtype_str,
                    start,
                ),
            },
            Err(_) => self.handle_upstream_failure(
                &cache_key,
                cacheable_query,
                query,
                req_id,
                req_rd,
                is_tcp,
                udp_max,
                msg.edns.is_some(),
                client_ip,
                &policy.group_name,
                &norm_qname,
                &qtype_str,
                start,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_upstream_failure(
        &self,
        cache_key: &CacheKey,
        cacheable_query: bool,
        query: &Query,
        req_id: u16,
        req_rd: bool,
        is_tcp: bool,
        udp_max: usize,
        client_has_edns: bool,
        client_ip: IpAddr,
        subnet_group: &str,
        norm_qname: &str,
        qtype_str: &str,
        start: Instant,
    ) -> Option<Vec<u8>> {
        if cacheable_query && let Some(stale) = self.cache.get_stale(cache_key, Instant::now()) {
            let (out_wire, rcode_str) =
                rewrite_cached_wire(&stale.wire, req_id, SERVE_STALE_TTL_SECS, client_has_edns);
            self.record_telemetry(
                client_ip,
                subnet_group,
                norm_qname,
                qtype_str,
                &rcode_str,
                "allow",
                "serve_stale",
                start,
                true,
            );
            return maybe_truncate_udp(out_wire, query, req_id, req_rd, is_tcp, udp_max);
        }

        self.telemetry.inc_servfail();
        let resp = error_response(req_id, req_rd, Some(query), ResponseCode::ServFail, true);
        self.record_telemetry(
            client_ip,
            subnet_group,
            norm_qname,
            qtype_str,
            "SERVFAIL",
            "servfail",
            "unbound",
            start,
            false,
        );
        resp.to_vec().ok()
    }

    /// Returns a point-in-time snapshot of version, cache occupancy, and packet counters.
    pub fn stats(&self) -> FullEdgeStats {
        let snap = self.snapshot.load();
        FullEdgeStats {
            snapshot_version: snap.version,
            komdigi_serial: snap.komdigi_serial,
            rpz_domain_count: snap.rpz_domain_count,
            cache_entries: self.cache.len(),
            counters: self.telemetry.stats_snapshot(),
        }
    }

    /// Flushes all entries from the L1 cache.
    pub fn flush_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.flush();
    }

    /// Drains up to `max` events from the non-blocking telemetry ring buffer.
    pub fn drain_telemetry(&self, max: usize) -> (Vec<QueryEvent>, u64) {
        self.telemetry.drain(max)
    }

    #[allow(clippy::too_many_arguments)]
    async fn chase_cname_target(
        &self,
        resp: &mut Message,
        initial_qname: &str,
        initial_target: Name,
        qtype: RecordType,
        req_rd: bool,
        cacheable_query: bool,
        dnssec_ok: bool,
        policy: &CompiledSubnetPolicy,
        snap: &Arc<CompiledSnapshot>,
        epoch_before: u64,
        now: Instant,
    ) {
        if qtype == RecordType::CNAME || !req_rd {
            return;
        }

        let mut visited = Vec::with_capacity(MAX_CNAME_CHASE_DEPTH + 1);
        visited.push(initial_qname.to_string());
        let mut current_target = initial_target;

        for _hop in 0..MAX_CNAME_CHASE_DEPTH {
            let norm_target = normalize_domain_str(&current_target.to_ascii());
            if visited.iter().any(|v| v == &norm_target) {
                break;
            }
            visited.push(norm_target.clone());

            if let Some(ovr) = snap.local_overrides.get(&norm_target) {
                if append_override_typed_records(resp, &current_target, qtype, ovr) {
                    break;
                }
                if let Some(raw_cname) = &ovr.cname
                    && let Ok(next_target) = parse_fqdn_name(raw_cname, "local_override CNAME")
                {
                    resp.add_answer(Record::from_rdata(
                        current_target,
                        ovr.ttl,
                        RData::CNAME(CNAME(next_target.clone())),
                    ));
                    current_target = next_target;
                    continue;
                }
                break;
            }

            let target_key = CacheKey::new(
                policy.policy_profile,
                &norm_target,
                u16::from(qtype),
                dnssec_ok,
            );
            if cacheable_query
                && let Some(hit) = self.cache.get(&target_key, now)
                && append_cached_answers(resp, &hit.wire, hit.remaining_ttl)
            {
                break;
            }

            let Ok(_upstream_permit) = self.upstream_slots.try_acquire() else {
                self.append_stale_answers(resp, &target_key, cacheable_query, now);
                break;
            };

            let mut upstream_q = Message::query();
            upstream_q.metadata.recursion_desired = true;
            upstream_q.add_query(Query::query(current_target.clone(), qtype));
            if dnssec_ok {
                let mut edns = hickory_proto::op::Edns::new();
                edns.set_max_payload(UDP_PAYLOAD_ADVERTISED);
                edns.set_dnssec_ok(true);
                upstream_q.edns = Some(edns);
            }
            let Ok(target_wire) = upstream_q.to_vec() else {
                break;
            };

            match self.upstream.forward(&target_wire).await {
                Ok(resp_wire) => {
                    if let Ok(resp_msg) = Message::from_vec(&resp_wire) {
                        let rcode = resp_msg.metadata.response_code;
                        if rcode == ResponseCode::ServFail {
                            self.append_stale_answers(resp, &target_key, cacheable_query, now);
                            break;
                        }
                        if cacheable_query
                            && (rcode == ResponseCode::NoError || rcode == ResponseCode::NXDomain)
                        {
                            let min_ttl = resp_msg
                                .answers
                                .iter()
                                .chain(resp_msg.authorities.iter())
                                .map(|r| r.ttl)
                                .min()
                                .unwrap_or(0)
                                .min(MAX_CACHE_TTL_SECS);
                            if min_ttl > 0
                                && Arc::ptr_eq(snap, &self.snapshot.load())
                                && epoch_before == self.cache_epoch.load(Ordering::Acquire)
                            {
                                self.cache.insert(
                                    target_key,
                                    resp_wire.clone(),
                                    min_ttl,
                                    Instant::now(),
                                );
                            }
                        }
                        if rcode == ResponseCode::NXDomain
                            && resp.metadata.response_code == ResponseCode::NoError
                        {
                            resp.metadata.response_code = ResponseCode::NXDomain;
                        }
                        for rec in resp_msg.answers {
                            resp.add_answer(rec);
                        }
                    }
                    break;
                }
                Err(_) => {
                    self.append_stale_answers(resp, &target_key, cacheable_query, now);
                    break;
                }
            }
        }
    }

    fn append_stale_answers(
        &self,
        resp: &mut Message,
        key: &CacheKey,
        cacheable_query: bool,
        now: Instant,
    ) {
        if cacheable_query && let Some(stale) = self.cache.get_stale(key, now) {
            append_cached_answers(resp, &stale.wire, SERVE_STALE_TTL_SECS);
        }
    }

    // Step 9: Non-Blocking Telemetry Tap
    #[allow(clippy::too_many_arguments)]
    fn record_telemetry(
        &self,
        client_ip: IpAddr,
        subnet_group: &str,
        domain: &str,
        qtype: &str,
        rcode: &str,
        action: &str,
        rule_source: &str,
        start: Instant,
        cache_hit: bool,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.telemetry.try_push(QueryEvent {
            ts,
            client_ip: client_ip.to_canonical().to_string(),
            subnet_group: subnet_group.to_string(),
            domain: domain.to_string(),
            qtype: qtype.to_string(),
            rcode: rcode.to_string(),
            action: action.to_string(),
            rule_source: rule_source.to_string(),
            latency_us,
            cache_hit,
        });
    }
}

fn maybe_truncate_udp(
    out_wire: Vec<u8>,
    query: &Query,
    req_id: u16,
    req_rd: bool,
    is_tcp: bool,
    udp_max: usize,
) -> Option<Vec<u8>> {
    if is_tcp || out_wire.len() <= udp_max {
        return Some(out_wire);
    }

    let mut tc_resp = Message::response(req_id, OpCode::Query);
    tc_resp.metadata.truncation = true;
    tc_resp.metadata.recursion_desired = req_rd;
    tc_resp.add_query(query.clone());
    if let Ok(parsed) = Message::from_vec(&out_wire) {
        tc_resp.metadata.authoritative = parsed.metadata.authoritative;
        tc_resp.metadata.recursion_available = parsed.metadata.recursion_available;
        tc_resp.metadata.response_code = parsed.metadata.response_code;
    } else {
        tc_resp.metadata.authoritative = out_wire.get(2).is_some_and(|b| b & 0x04 != 0);
        tc_resp.metadata.recursion_available = out_wire.get(3).is_some_and(|b| b & 0x80 != 0);
    }
    tc_resp.to_vec().ok()
}

fn normalize_domain_str(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_opt_ipv4(raw: Option<&str>, field: &str) -> Result<Option<Ipv4Addr>, String> {
    raw.map(|s| {
        s.trim()
            .parse::<Ipv4Addr>()
            .map_err(|e| format!("invalid {field} {s:?}: {e}"))
    })
    .transpose()
}

fn parse_opt_ipv6(raw: Option<&str>, field: &str) -> Result<Option<Ipv6Addr>, String> {
    raw.map(|s| {
        s.trim()
            .parse::<Ipv6Addr>()
            .map_err(|e| format!("invalid {field} {s:?}: {e}"))
    })
    .transpose()
}

fn parse_fqdn_name(raw: &str, context: &str) -> Result<Name, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("empty {context}"));
    }
    let fqdn = if trimmed.ends_with('.') {
        trimmed.to_string()
    } else {
        format!("{trimmed}.")
    };
    let mut name = Name::from_ascii(&fqdn)
        .map_err(|e| format!("invalid {context} {raw:?}: {e}"))?
        .to_lowercase();
    name.set_fqdn(true);
    if name.is_root() {
        return Err(format!("{context} cannot be root '.'"));
    }
    Ok(name)
}

fn error_response(
    req_id: u16,
    req_rd: bool,
    query: Option<&Query>,
    rcode: ResponseCode,
    ra: bool,
) -> Message {
    let mut resp = Message::response(req_id, OpCode::Query);
    resp.metadata.recursion_desired = req_rd;
    resp.metadata.recursion_available = ra;
    resp.metadata.response_code = rcode;
    if let Some(q) = query {
        resp.add_query(q.clone());
    }
    resp
}

fn append_cached_answers(resp: &mut Message, wire: &[u8], ttl: u32) -> bool {
    let Ok(cached_msg) = Message::from_vec(wire) else {
        return false;
    };
    if cached_msg.metadata.response_code == ResponseCode::NXDomain
        && resp.metadata.response_code == ResponseCode::NoError
    {
        resp.metadata.response_code = ResponseCode::NXDomain;
    }
    for mut rec in cached_msg.answers {
        rec.ttl = ttl;
        resp.add_answer(rec);
    }
    true
}

fn append_override_typed_records(
    resp: &mut Message,
    owner: &Name,
    qtype: RecordType,
    ovr: &LocalOverrideSpec,
) -> bool {
    let mut answered = false;
    match qtype {
        RecordType::A => {
            for raw in &ovr.a {
                if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
                    resp.add_answer(Record::from_rdata(owner.clone(), ovr.ttl, RData::A(A(ip))));
                    answered = true;
                }
            }
        }
        RecordType::AAAA => {
            for raw in &ovr.aaaa {
                if let Ok(ip) = raw.trim().parse::<Ipv6Addr>() {
                    resp.add_answer(Record::from_rdata(
                        owner.clone(),
                        ovr.ttl,
                        RData::AAAA(AAAA(ip)),
                    ));
                    answered = true;
                }
            }
        }
        RecordType::TXT => {
            for raw in &ovr.txt {
                if let Ok(txt) = TXT::try_new([raw.as_bytes()].into_iter()) {
                    resp.add_answer(Record::from_rdata(owner.clone(), ovr.ttl, RData::TXT(txt)));
                    answered = true;
                }
            }
        }
        _ => {}
    }
    answered
}

fn build_override_response(
    query: &Query,
    req_id: u16,
    req_rd: bool,
    ovr: &LocalOverrideSpec,
) -> Message {
    let mut resp = Message::response(req_id, OpCode::Query);
    resp.metadata.recursion_desired = req_rd;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(query.clone());

    let qname = query.name().clone();
    let answered = append_override_typed_records(&mut resp, &qname, query.query_type(), ovr);

    if !answered
        && let Some(raw_cname) = &ovr.cname
        && let Ok(target) = parse_fqdn_name(raw_cname, "local_override CNAME")
    {
        resp.add_answer(Record::from_rdata(
            qname,
            ovr.ttl,
            RData::CNAME(CNAME(target)),
        ));
    }

    resp
}

fn synthesize_block_response(
    query: &Query,
    req_id: u16,
    req_rd: bool,
    action: &BlockAction,
    policy: &CompiledSubnetPolicy,
    snap: &CompiledSnapshot,
) -> Message {
    let mut resp = Message::response(req_id, OpCode::Query);
    resp.metadata.recursion_desired = req_rd;
    resp.metadata.recursion_available = true;
    resp.add_query(query.clone());

    match action {
        BlockAction::BlockPageRedirect => {
            resp.metadata.response_code = ResponseCode::NoError;
            match query.query_type() {
                RecordType::A => {
                    if let Some(ip) = policy.block_ipv4.or(snap.default_block_ipv4) {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            snap.block_ttl,
                            RData::A(A(ip)),
                        ));
                    }
                }
                RecordType::AAAA => {
                    // Anti-leak invariant: return clean NODATA when no IPv6 Block Page IP is configured.
                    if let Some(ip) = policy.block_ipv6.or(snap.default_block_ipv6) {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            snap.block_ttl,
                            RData::AAAA(AAAA(ip)),
                        ));
                    }
                }
                // Anti-leak invariant: clean NODATA for HTTPS (65), SVCB (64), and all other QTYPEs.
                _ => {}
            }
        }
        BlockAction::NxDomain => {
            resp.metadata.response_code = ResponseCode::NXDomain;
        }
        BlockAction::NoData => {
            resp.metadata.response_code = ResponseCode::NoError;
        }
        BlockAction::Cname(target) => {
            resp.metadata.response_code = ResponseCode::NoError;
            if let Ok(cname) = parse_fqdn_name(target, "block CNAME") {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    snap.block_ttl,
                    RData::CNAME(CNAME(cname)),
                ));
            }
        }
    }

    resp
}

/// Rewrites a cached upstream answer for one client. The cache is keyed by DO bit only, so the
/// stored wire may have been produced for an EDNS client; `client_has_edns` decides whether the
/// answer carries an OPT record (RFC 6891: a responder must not send OPT to a client that did not
/// send one).
/// UDP payload size advertised in an OPT record the edge adds itself (DNS flag day 2020 value).
const UDP_PAYLOAD_ADVERTISED: u16 = 1232;

fn rewrite_cached_wire(
    wire: &[u8],
    req_id: u16,
    ttl: u32,
    client_has_edns: bool,
) -> (Vec<u8>, String) {
    if let Ok(mut msg) = Message::from_vec(wire) {
        msg.metadata.id = req_id;
        if !client_has_edns {
            msg.edns = None;
        } else if msg.edns.is_none() {
            // The entry was cached for a non-EDNS client; an EDNS client expects an OPT back.
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(UDP_PAYLOAD_ADVERTISED);
            msg.edns = Some(edns);
        }
        for rec in msg
            .answers
            .iter_mut()
            .chain(msg.authorities.iter_mut())
            .chain(msg.additionals.iter_mut())
        {
            rec.ttl = ttl;
        }
        let rcode_str = format_rcode(msg.metadata.response_code);
        if let Ok(encoded) = msg.to_vec() {
            return (encoded, rcode_str);
        }
    }

    let mut fallback = wire.to_vec();
    if fallback.len() >= 2 {
        fallback[0..2].copy_from_slice(&req_id.to_be_bytes());
    }
    (fallback, "NOERROR".to_string())
}

fn format_rcode(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".to_string(),
        ResponseCode::FormErr => "FORMERR".to_string(),
        ResponseCode::ServFail => "SERVFAIL".to_string(),
        ResponseCode::NXDomain => "NXDOMAIN".to_string(),
        ResponseCode::NotImp => "NOTIMP".to_string(),
        ResponseCode::Refused => "REFUSED".to_string(),
        other => format!("{other:?}").to_ascii_uppercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{
        CustomBlockRuleSpec, ReverseZoneSpec, SoaSpec, SubnetPolicySpec,
        write_uncompressed_snapshot,
    };
    use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, PTR, TXT};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::collections::HashMap;
    use std::fs::File;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tempfile::tempdir;
    use tokio::net::UdpSocket;

    fn make_query_wire(id: u16, qname: &str, qtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = id;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(qname).unwrap(), qtype));
        msg.to_vec().unwrap()
    }

    async fn spawn_mock_upstream(
        ttl: u32,
        a_ip: Ipv4Addr,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                calls_ref.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                if let Some(q) = req.queries.first()
                    && q.query_type() == RecordType::A
                {
                    resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(a_ip))));
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        (addr, calls, handle)
    }

    fn base_reverse_zone() -> ReverseZoneSpec {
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
            glue: vec![],
            auto_ptr_template: Some("{a}-{b}-{c}-{d}.as149369.deka.net.id.".into()),
            overrides: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn blocked_domain_returns_ipv4_redirect_and_nodata_for_aaaa_https_svcb() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(300, Ipv4Addr::new(1, 2, 3, 4)).await;

        let meta = SnapshotMeta {
            rrl: RrlConfig::default(),
            reverse_zones: vec![base_reverse_zone()],
            subnet_policies: vec![
                SubnetPolicySpec {
                    cidr: "192.168.88.0/24".into(),
                    group_name: "pppoe".into(),
                    policy_profile: 1,
                    allow_recursion: true,
                    filtering_enabled: true,
                    block_action: BlockAction::BlockPageRedirect,
                    block_ipv4: Some("103.180.196.169".into()),
                    block_ipv6: None,
                    whitelist_domains: vec![],
                },
                SubnetPolicySpec {
                    cidr: "10.10.0.0/24".into(),
                    group_name: "noc-bypass".into(),
                    policy_profile: 2,
                    allow_recursion: true,
                    filtering_enabled: false,
                    block_action: BlockAction::BlockPageRedirect,
                    block_ipv4: None,
                    block_ipv6: None,
                    whitelist_domains: vec![],
                },
            ],
            local_overrides: vec![],
            whitelist_domains: vec![],
            custom_blocklist: vec![],
            default_block_ipv4: Some("103.180.196.169".into()),
            default_block_ipv6: None,
            block_ttl: 60,
        };
        let mut rpz = SuffixTrieBuilder::new();
        rpz.insert("judi.test", 1);

        let compiled = CompiledSnapshot::from_parts(1, 100, meta, rpz).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );

        let pppoe_ip: IpAddr = "192.168.88.50".parse().unwrap();
        let bypass_ip: IpAddr = "10.10.0.5".parse().unwrap();
        let external_ip: IpAddr = "8.8.8.8".parse().unwrap();

        // 1. PPPoE client querying A judi.test -> NOERROR, 1 answer = 103.180.196.169, TTL=60
        let r1 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(1, "judi.test.", RecordType::A),
                    pppoe_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r1.answers.len(), 1);
        assert_eq!(
            r1.answers[0].data,
            RData::A(A(Ipv4Addr::new(103, 180, 196, 169)))
        );
        assert_eq!(r1.answers[0].ttl, 60);
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // 2. PPPoE client querying AAAA judi.test -> NOERROR, 0 answers (NODATA, never calls upstream!)
        let r2 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(2, "judi.test.", RecordType::AAAA),
                    pppoe_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r2.metadata.response_code, ResponseCode::NoError);
        assert!(r2.answers.is_empty());
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // 3. PPPoE client querying HTTPS (65) judi.test -> NOERROR, 0 answers (NODATA)
        let r3 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(3, "judi.test.", RecordType::HTTPS),
                    pppoe_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r3.metadata.response_code, ResponseCode::NoError);
        assert!(r3.answers.is_empty());

        // 4. PPPoE client querying SVCB (64) judi.test -> NOERROR, 0 answers (NODATA)
        let r4 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(4, "judi.test.", RecordType::SVCB),
                    pppoe_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r4.metadata.response_code, ResponseCode::NoError);
        assert!(r4.answers.is_empty());
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // 5. NOC bypass client querying A judi.test -> NOERROR, 1 answer = 1.2.3.4 (from upstream)
        let r5 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(5, "judi.test.", RecordType::A),
                    bypass_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r5.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r5.answers.len(), 1);
        assert_eq!(r5.answers[0].data, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))));
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // 6. PPPoE client querying A judi.test again -> still 103.180.196.169
        let r6 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(6, "judi.test.", RecordType::A),
                    pppoe_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r6.answers[0].data,
            RData::A(A(Ipv4Addr::new(103, 180, 196, 169)))
        );

        // 7. External IP 8.8.8.8 querying A google.com -> REFUSED
        let r7 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(7, "google.com.", RecordType::A),
                    external_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r7.metadata.response_code, ResponseCode::Refused);

        // 8. External IP 8.8.8.8 querying PTR inside reverse zone -> AA=1 NOERROR
        let r8 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(8, "169.196.180.103.in-addr.arpa.", RecordType::PTR),
                    external_ip,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(r8.metadata.authoritative);
        assert_eq!(r8.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            r8.answers[0].data,
            RData::PTR(PTR(Name::from_ascii(
                "103-180-196-169.as149369.deka.net.id."
            )
            .unwrap()))
        );

        let stats = runtime.stats();
        assert_eq!(stats.counters.blocked_komdigi, 5);
        assert_eq!(stats.counters.refused_count, 1);
        assert_eq!(stats.counters.reverse_auth_hits, 1);
        let (events, dropped) = runtime.drain_telemetry(16);
        assert_eq!(dropped, 0);
        assert_eq!(events.len(), 8);
        assert_eq!(events[0].action, "block");
        assert_eq!(events[0].rule_source, "komdigi_rpz");
        assert_eq!(events[6].action, "refuse");
        assert_eq!(events[7].action, "reverse_auth");

        up_handle.abort();
    }

    #[tokio::test]
    async fn whitelist_passthru_local_overrides_and_custom_block_actions() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(120, Ipv4Addr::new(9, 9, 9, 9)).await;

        let meta = SnapshotMeta {
            rrl: RrlConfig::default(),
            reverse_zones: vec![],
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: Some("2001:db8::169".into()),
                whitelist_domains: vec!["sub.judi.test".into()],
            }],
            local_overrides: vec![LocalOverrideSpec {
                name: "block.deka.net.id".into(),
                ttl: 300,
                a: vec!["103.180.196.169".into()],
                aaaa: vec!["2001:db8::169".into()],
                cname: None,
                txt: vec!["deka-block".into()],
            }],
            whitelist_domains: vec!["safe.judi.test".into()],
            custom_blocklist: vec![
                CustomBlockRuleSpec {
                    domain: "nx.bad.test".into(),
                    action: Some(BlockAction::NxDomain),
                },
                CustomBlockRuleSpec {
                    domain: "cname.bad.test".into(),
                    action: Some(BlockAction::Cname("block.deka.net.id.".into())),
                },
                CustomBlockRuleSpec {
                    domain: "nodata.bad.test".into(),
                    action: Some(BlockAction::NoData),
                },
                CustomBlockRuleSpec {
                    domain: "default.bad.test".into(),
                    action: None,
                },
            ],
            default_block_ipv4: None,
            default_block_ipv6: None,
            block_ttl: 60,
        };
        let mut rpz = SuffixTrieBuilder::new();
        rpz.insert("judi.test", 1);

        let compiled = CompiledSnapshot::from_parts(2, 200, meta, rpz).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.10".parse().unwrap();

        // Global whitelist bypasses RPZ
        let wl1 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(10, "safe.judi.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(wl1.answers[0].data, RData::A(A(Ipv4Addr::new(9, 9, 9, 9))));

        // Per-subnet whitelist bypasses RPZ
        let wl2 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(11, "sub.judi.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(wl2.answers[0].data, RData::A(A(Ipv4Addr::new(9, 9, 9, 9))));
        assert_eq!(up_calls.load(Ordering::SeqCst), 2);

        // Local override A, AAAA, TXT
        let ov_a = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(12, "block.deka.net.id.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ov_a.answers[0].data,
            RData::A(A(Ipv4Addr::new(103, 180, 196, 169)))
        );
        let ov_v6 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(13, "block.deka.net.id.", RecordType::AAAA),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ov_v6.answers[0].data,
            RData::AAAA(AAAA("2001:db8::169".parse::<Ipv6Addr>().unwrap()))
        );
        let ov_txt = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(14, "block.deka.net.id.", RecordType::TXT),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ov_txt.answers[0].data,
            RData::TXT(TXT::try_new(["deka-block".as_bytes()].into_iter()).unwrap())
        );

        // Custom blocklist actions
        let nx = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(15, "nx.bad.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);

        let cn = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(16, "cname.bad.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cn.answers[0].data,
            RData::CNAME(CNAME(Name::from_ascii("block.deka.net.id.").unwrap()))
        );

        let nd = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(17, "nodata.bad.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(nd.metadata.response_code, ResponseCode::NoError);
        assert!(nd.answers.is_empty());

        let def_rule = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(18, "default.bad.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            def_rule.answers[0].data,
            RData::A(A(Ipv4Addr::new(103, 180, 196, 169)))
        );

        // Configured block_ipv6 answers AAAA on BlockPageRedirect
        let rpz_v6 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(19, "judi.test.", RecordType::AAAA),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rpz_v6.answers[0].data,
            RData::AAAA(AAAA("2001:db8::169".parse::<Ipv6Addr>().unwrap()))
        );

        assert_eq!(runtime.stats().counters.blocked_custom, 4);
        up_handle.abort();
    }

    #[tokio::test]
    async fn l1_cache_hit_serve_stale_and_servfail_fallback() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(1, Ipv4Addr::new(5, 6, 7, 8)).await;

        let meta = SnapshotMeta {
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: false,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: None,
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            ..SnapshotMeta::default()
        };
        let compiled = CompiledSnapshot::from_parts(3, 1, meta, SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_millis(80)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.20".parse().unwrap();

        // Miss populates cache (TTL=1s)
        let first = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(100, "cached.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first.metadata.id, 100);
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // Immediate second query hits L1 cache with rewritten ID
        let second = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(101, "cached.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(second.metadata.id, 101);
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // Wait for 1s TTL to expire, then kill upstream so serve-stale kicks in
        tokio::time::sleep(Duration::from_millis(1100)).await;
        up_handle.abort();

        let stale = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(102, "cached.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stale.metadata.id, 102);
        assert_eq!(stale.metadata.response_code, ResponseCode::NoError);
        assert_eq!(stale.answers[0].ttl, 5);
        assert_eq!(
            stale.answers[0].data,
            RData::A(A(Ipv4Addr::new(5, 6, 7, 8)))
        );

        // Uncached domain while upstream is down -> SERVFAIL
        let sf = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(103, "uncached.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sf.metadata.id, 103);
        assert_eq!(sf.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(runtime.stats().counters.servfail_count, 1);
    }

    #[tokio::test]
    async fn reload_snapshot_swaps_atomically_flushes_cache_and_keeps_old_on_error() {
        let (up_addr, _, up_handle) = spawn_mock_upstream(300, Ipv4Addr::new(8, 8, 4, 4)).await;

        let meta_v1 = SnapshotMeta {
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::NxDomain,
                block_ipv4: None,
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            ..SnapshotMeta::default()
        };
        let compiled_v1 =
            CompiledSnapshot::from_parts(10, 50, meta_v1.clone(), SuffixTrieBuilder::new())
                .unwrap();
        let runtime = EdgeRuntime::new(
            compiled_v1,
            UpstreamClient::new(up_addr, Duration::from_secs(1)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.30".parse().unwrap();

        // Populate cache
        runtime
            .handle_packet(
                &make_query_wire(200, "newlyblocked.test.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        assert_eq!(runtime.stats().cache_entries, 1);

        // Failing reload preserves existing snapshot & cache
        let dir = tempdir().unwrap();
        let bad_path = dir.path().join("missing.bin");
        assert!(runtime.reload_snapshot(&bad_path).is_err());
        assert_eq!(runtime.stats().snapshot_version, 10);
        assert_eq!(runtime.stats().cache_entries, 1);

        // Valid reload swaps snapshot, updates version, flushes cache
        let snap_path = dir.path().join("v11.bin");
        {
            let f = File::create(&snap_path).unwrap();
            write_uncompressed_snapshot(f, 11, 51, 1_700_000_000, &meta_v1, &["newlyblocked.test"])
                .unwrap();
        }
        let reload = runtime.reload_snapshot(&snap_path).unwrap();
        assert_eq!(reload.snapshot_version, 11);
        assert_eq!(reload.komdigi_serial, 51);
        assert_eq!(reload.rpz_domain_count, 1);
        assert_eq!(runtime.stats().cache_entries, 0);

        let blocked = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(201, "newlyblocked.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(blocked.metadata.response_code, ResponseCode::NXDomain);

        up_handle.abort();
    }

    #[tokio::test]
    async fn exhausted_upstream_slots_fail_fast_without_affecting_local_answers() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(60, Ipv4Addr::new(1, 1, 1, 1)).await;
        let meta = SnapshotMeta {
            reverse_zones: vec![base_reverse_zone()],
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            default_block_ipv4: Some("103.180.196.169".into()),
            block_ttl: 60,
            ..SnapshotMeta::default()
        };
        let mut rpz = SuffixTrieBuilder::new();
        rpz.insert("judi.test", 1);
        let compiled = CompiledSnapshot::from_parts(1, 1, meta, rpz).unwrap();
        // Zero upstream slots == every slot is busy waiting on a slow Unbound.
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        )
        .with_max_upstream_inflight(0);
        let client: IpAddr = "192.168.88.50".parse().unwrap();

        // A cache miss must not wait for an upstream slot: immediate SERVFAIL, upstream untouched.
        let started = Instant::now();
        let miss = runtime
            .handle_packet(
                &make_query_wire(1, "example.test.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            Message::from_vec(&miss).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // Blocked domains and reverse zones need no upstream and keep being answered.
        let blocked = runtime
            .handle_packet(
                &make_query_wire(2, "judi.test.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&blocked).unwrap().answers.len(),
            1,
            "blocked domain still redirected to the block page"
        );
        up_handle.abort();
    }

    #[tokio::test]
    async fn rrl_applies_before_parsing_so_over_limit_ip_gets_no_formerr_or_notimp() {
        let (up_addr, _, up_handle) = spawn_mock_upstream(60, Ipv4Addr::new(1, 1, 1, 1)).await;
        let meta = SnapshotMeta {
            rrl: RrlConfig {
                enabled: true,
                per_ip_qps: 1,
                per_prefix_qps: 0,
                burst: 1,
                slip_ratio: 0,
                ipv4_prefix_len: 24,
                ipv6_prefix_len: 56,
            },
            ..SnapshotMeta::default()
        };
        let compiled = CompiledSnapshot::from_parts(1, 1, meta, SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(1)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "203.0.113.9".parse().unwrap();
        let malformed = [
            0xAA, 0xBB, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        // The first packet spends the whole burst; it is answered (FORMERR) as before.
        let first = runtime.handle_packet(&malformed, client, false).await;
        assert!(
            first.is_some(),
            "first malformed packet is within the limit"
        );

        // Everything after that is over the limit: it must be dropped without being parsed or
        // answered, otherwise a spoofed-source flood of junk is a reflection and CPU vector.
        for _ in 0..5 {
            assert!(
                runtime
                    .handle_packet(&malformed, client, false)
                    .await
                    .is_none(),
                "over-limit malformed packet must be dropped, not answered with FORMERR"
            );
        }
        let mut notimp = make_query_wire(7, "x.test.", RecordType::A);
        notimp[2] |= 0x28; // opcode = 5 (UPDATE)
        assert!(
            runtime
                .handle_packet(&notimp, client, false)
                .await
                .is_none(),
            "over-limit non-query opcode must be dropped, not answered with NOTIMP"
        );
        assert_eq!(runtime.stats().counters.rrl_drops, 6);
        up_handle.abort();
    }

    #[tokio::test]
    async fn rrl_drop_slip_truncate_and_wire_validation() {
        let (up_addr, _, up_handle) = spawn_mock_upstream(60, Ipv4Addr::new(1, 1, 1, 1)).await;
        let meta = SnapshotMeta {
            rrl: RrlConfig {
                enabled: true,
                per_ip_qps: 1,
                per_prefix_qps: 100,
                burst: 1,
                slip_ratio: 2,
                ipv4_prefix_len: 24,
                ipv6_prefix_len: 56,
            },
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: false,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: None,
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            ..SnapshotMeta::default()
        };
        let compiled = CompiledSnapshot::from_parts(1, 1, meta, SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(1)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.40".parse().unwrap();

        // < 12 bytes -> None
        assert!(
            runtime
                .handle_packet(&[1, 2, 3], client, false)
                .await
                .is_none()
        );

        // 1st allowed (consumes burst=1)
        let ok = runtime
            .handle_packet(
                &make_query_wire(300, "one.test.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&ok).unwrap().metadata.response_code,
            ResponseCode::NoError
        );

        // 2nd over limit -> Drop (slip_counter=1, 1 % 2 != 0)
        assert!(
            runtime
                .handle_packet(
                    &make_query_wire(301, "two.test.", RecordType::A),
                    client,
                    false
                )
                .await
                .is_none()
        );

        // 3rd over limit -> SlipTruncate (slip_counter=2, 2 % 2 == 0)
        let slip = runtime
            .handle_packet(
                &make_query_wire(302, "three.test.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        let slip_msg = Message::from_vec(&slip).unwrap();
        assert!(slip_msg.metadata.truncation);
        assert!(slip_msg.answers.is_empty());

        let stats = runtime.stats();
        assert_eq!(stats.counters.rrl_drops, 1);
        assert_eq!(stats.counters.rrl_slips, 1);

        // Malformed wire >= 12 bytes -> FORMERR. Parsing now happens after RRL, so use a client in
        // a different /24 whose buckets are still full.
        let fresh_client: IpAddr = "198.51.100.41".parse().unwrap();
        let bad_wire = [
            0xAA, 0xBB, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let formerr = Message::from_vec(
            &runtime
                .handle_packet(&bad_wire, fresh_client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(formerr.metadata.id, 0xAABB);
        assert_eq!(formerr.metadata.response_code, ResponseCode::FormErr);

        up_handle.abort();
    }

    fn policy_meta() -> SnapshotMeta {
        SnapshotMeta {
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            ..SnapshotMeta::default()
        }
    }

    #[tokio::test]
    async fn udp_payload_limit_truncates_large_answers_and_caches_full_for_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let tcp_listener = TcpListener::bind(addr).await.unwrap();
        let up_calls = Arc::new(AtomicUsize::new(0));
        let up_calls_ref = up_calls.clone();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.truncation = true;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            for q in &req.queries {
                resp.add_query(q.clone());
            }
            udp_sock
                .send_to(&resp.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            up_calls_ref.fetch_add(1, Ordering::SeqCst);
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();

            let req = Message::from_vec(&qbuf).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            for q in &req.queries {
                resp.add_query(q.clone());
            }
            let qname = req.queries[0].name().clone();
            // Add 40 A records so wire length cleanly exceeds 512 bytes.
            for i in 1..=40u8 {
                resp.add_answer(Record::from_rdata(
                    qname.clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(10, 20, 30, i))),
                ));
            }
            let wire = resp.to_vec().unwrap();
            assert!(wire.len() > 512);
            stream
                .write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&wire).await.unwrap();
            stream.flush().await.unwrap();
        });

        let compiled =
            CompiledSnapshot::from_parts(1, 1, policy_meta(), SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.10".parse().unwrap();

        // 512B non-EDNS UDP query gets TC=1 truncated response while L1Cache stores full answer.
        let udp_wire = runtime
            .handle_packet(
                &make_query_wire(401, "huge.example.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        assert!(udp_wire.len() <= 512);
        let udp_msg = Message::from_vec(&udp_wire).unwrap();
        assert_eq!(udp_msg.metadata.id, 401);
        assert!(udp_msg.metadata.truncation);
        assert!(udp_msg.metadata.recursion_desired);
        assert!(udp_msg.metadata.recursion_available);
        assert_eq!(udp_msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(udp_msg.queries.len(), 1);
        assert!(udp_msg.answers.is_empty());
        assert_eq!(runtime.stats().cache_entries, 1);

        // Retrying over TCP hits L1Cache (upstream still called once) and returns full 40 answers.
        let tcp_wire = runtime
            .handle_packet(
                &make_query_wire(402, "huge.example.", RecordType::A),
                client,
                true,
            )
            .await
            .unwrap();
        assert!(tcp_wire.len() > 512);
        let tcp_msg = Message::from_vec(&tcp_wire).unwrap();
        assert_eq!(tcp_msg.metadata.id, 402);
        assert!(!tcp_msg.metadata.truncation);
        assert_eq!(tcp_msg.answers.len(), 40);
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // EDNS0 UDP query with 4096-byte payload budget also receives full cached answer over UDP.
        let mut edns_q = Message::query();
        edns_q.metadata.id = 403;
        edns_q.metadata.recursion_desired = true;
        edns_q.add_query(Query::query(
            Name::from_ascii("huge.example.").unwrap(),
            RecordType::A,
        ));
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(4096);
        edns_q.edns = Some(edns);
        let edns_wire = runtime
            .handle_packet(&edns_q.to_vec().unwrap(), client, false)
            .await
            .unwrap();
        let edns_msg = Message::from_vec(&edns_wire).unwrap();
        assert!(!edns_msg.metadata.truncation);
        assert_eq!(edns_msg.answers.len(), 40);

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    #[tokio::test]
    async fn rd0_and_cd1_queries_bypass_l1_cache_lookup_and_insert() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let up_calls = Arc::new(AtomicUsize::new(0));
        let up_calls_ref = up_calls.clone();

        let up_handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                up_calls_ref.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.checking_disabled = req.metadata.checking_disabled;
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                if req.metadata.recursion_desired {
                    let ip = if req.metadata.checking_disabled {
                        Ipv4Addr::new(1, 1, 1, 1)
                    } else {
                        Ipv4Addr::new(2, 2, 2, 2)
                    };
                    resp.add_answer(Record::from_rdata(
                        req.queries[0].name().clone(),
                        300,
                        RData::A(A(ip)),
                    ));
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let compiled =
            CompiledSnapshot::from_parts(1, 1, policy_meta(), SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.15".parse().unwrap();

        // 1. CD=1 query must NOT populate L1Cache.
        let mut cd1 = Message::query();
        cd1.metadata.id = 501;
        cd1.metadata.recursion_desired = true;
        cd1.metadata.checking_disabled = true;
        cd1.add_query(Query::query(
            Name::from_ascii("dnssec.example.").unwrap(),
            RecordType::A,
        ));
        let r_cd1 = Message::from_vec(
            &runtime
                .handle_packet(&cd1.to_vec().unwrap(), client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_cd1.answers[0].data,
            RData::A(A(Ipv4Addr::new(1, 1, 1, 1)))
        );
        assert_eq!(runtime.stats().cache_entries, 0);

        // 2. Subsequent CD=0 query must miss cache, get validated 2.2.2.2, and cache it.
        let r_cd0 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(502, "dnssec.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_cd0.answers[0].data,
            RData::A(A(Ipv4Addr::new(2, 2, 2, 2)))
        );
        assert_eq!(runtime.stats().cache_entries, 1);
        assert_eq!(up_calls.load(Ordering::SeqCst), 2);

        // 3. Another CD=1 query must bypass the cached CD=0 entry and hit upstream.
        cd1.metadata.id = 503;
        let r_cd1_again = Message::from_vec(
            &runtime
                .handle_packet(&cd1.to_vec().unwrap(), client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_cd1_again.answers[0].data,
            RData::A(A(Ipv4Addr::new(1, 1, 1, 1)))
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 3);

        // 4. RD=0 query must NOT populate L1Cache or hit cached RD=1 entry.
        let mut rd0 = Message::query();
        rd0.metadata.id = 504;
        rd0.metadata.recursion_desired = false;
        rd0.add_query(Query::query(
            Name::from_ascii("nonrec.example.").unwrap(),
            RecordType::A,
        ));
        let r_rd0 = Message::from_vec(
            &runtime
                .handle_packet(&rd0.to_vec().unwrap(), client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(r_rd0.answers.is_empty());
        assert_eq!(runtime.stats().cache_entries, 1);

        let r_rd1 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(505, "nonrec.example.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_rd1.answers[0].data,
            RData::A(A(Ipv4Addr::new(2, 2, 2, 2)))
        );
        assert_eq!(runtime.stats().cache_entries, 2);
        assert_eq!(up_calls.load(Ordering::SeqCst), 5);

        // Subsequent RD=0 must still bypass the now-populated L1Cache.
        rd0.metadata.id = 506;
        let r_rd0_again = Message::from_vec(
            &runtime
                .handle_packet(&rd0.to_vec().unwrap(), client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(r_rd0_again.answers.is_empty());
        assert_eq!(up_calls.load(Ordering::SeqCst), 6);

        up_handle.abort();
    }

    #[tokio::test]
    async fn inflight_upstream_does_not_repopulate_cache_after_flush_or_reload() {
        use tokio::sync::Notify;

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let req_seen = Arc::new(Notify::new());
        let allow_reply = Arc::new(Notify::new());
        let req_seen_ref = req_seen.clone();
        let allow_reply_ref = allow_reply.clone();

        let up_handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                req_seen_ref.notify_one();
                allow_reply_ref.notified().await;

                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(req.queries[0].clone());
                resp.add_answer(Record::from_rdata(
                    req.queries[0].name().clone(),
                    300,
                    RData::A(A(Ipv4Addr::new(9, 8, 7, 6))),
                ));
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let compiled =
            CompiledSnapshot::from_parts(1, 1, policy_meta(), SuffixTrieBuilder::new()).unwrap();
        let runtime = Arc::new(EdgeRuntime::new(
            compiled,
            UpstreamClient::new(addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        ));
        let client: IpAddr = "192.168.88.25".parse().unwrap();

        // Case A: flush_cache() while query is awaiting upstream.
        let rt_a = Arc::clone(&runtime);
        let q_a = tokio::spawn(async move {
            rt_a.handle_packet(
                &make_query_wire(601, "race-flush.example.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap()
        });
        req_seen.notified().await;
        runtime.flush_cache();
        allow_reply.notify_one();
        let _ = q_a.await.unwrap();
        assert_eq!(
            runtime.stats().cache_entries,
            0,
            "in-flight query must not re-populate cache after flush_cache()"
        );

        // Case B: reload_snapshot() while query is awaiting upstream.
        let dir = tempdir().unwrap();
        let snap_path = dir.path().join("v2.bin");
        {
            let f = File::create(&snap_path).unwrap();
            write_uncompressed_snapshot(f, 2, 2, 1_700_000_000, &policy_meta(), &[]).unwrap();
        }
        let rt_b = Arc::clone(&runtime);
        let q_b = tokio::spawn(async move {
            rt_b.handle_packet(
                &make_query_wire(602, "race-reload.example.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap()
        });
        req_seen.notified().await;
        runtime.reload_snapshot(&snap_path).unwrap();
        allow_reply.notify_one();
        let _ = q_b.await.unwrap();
        assert_eq!(
            runtime.stats().cache_entries,
            0,
            "in-flight query must not re-populate cache after reload_snapshot()"
        );

        up_handle.abort();
    }

    #[tokio::test]
    async fn qr1_malformed_packet_drops_silently_local_override_validation_and_canonical_ip() {
        let (up_addr, _, up_handle) = spawn_mock_upstream(60, Ipv4Addr::new(1, 2, 3, 4)).await;
        let compiled =
            CompiledSnapshot::from_parts(1, 1, policy_meta(), SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(1)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );

        // Malformed >=12B packet with QR=1 (0x81) must return None and not increment total_queries.
        let qr1_malformed = [
            0xCA, 0xFE, 0x81, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(
            runtime
                .handle_packet(&qr1_malformed, "192.168.88.50".parse().unwrap(), false)
                .await
                .is_none()
        );
        assert_eq!(runtime.stats().counters.total_queries, 0);

        // IPv4-mapped IPv6 client_ip is normalized to canonical IPv4 in QueryEvent telemetry.
        let mapped_client: IpAddr = "::ffff:192.168.88.50".parse().unwrap();
        let resp = runtime
            .handle_packet(
                &make_query_wire(701, "canonical.example.", RecordType::A),
                mapped_client,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&resp).unwrap().metadata.response_code,
            ResponseCode::NoError
        );
        let (events, _) = runtime.drain_telemetry(8);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].client_ip, "192.168.88.50");

        // LocalOverrideSpec validation rejects invalid domain names and CNAME + A/AAAA/TXT combos.
        let mut bad_name_meta = policy_meta();
        bad_name_meta.local_overrides.push(LocalOverrideSpec {
            name: "bad..override.test".into(),
            ttl: 60,
            a: vec!["1.2.3.4".into()],
            aaaa: vec![],
            cname: None,
            txt: vec![],
        });
        assert!(
            CompiledSnapshot::from_parts(1, 1, bad_name_meta, SuffixTrieBuilder::new()).is_err()
        );

        let mut cname_combo_meta = policy_meta();
        cname_combo_meta.local_overrides.push(LocalOverrideSpec {
            name: "combo.override.test".into(),
            ttl: 60,
            a: vec!["1.2.3.4".into()],
            aaaa: vec![],
            cname: Some("target.override.test.".into()),
            txt: vec![],
        });
        assert!(
            CompiledSnapshot::from_parts(1, 1, cname_combo_meta, SuffixTrieBuilder::new()).is_err()
        );

        up_handle.abort();
    }

    #[tokio::test]
    async fn cached_answer_carries_opt_only_for_clients_that_sent_edns() {
        use tokio::net::UdpSocket;

        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&upstream_calls);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await else {
                    return;
                };
                calls.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = true;
                resp.metadata.recursion_available = true;
                resp.add_query(req.queries[0].clone());
                resp.add_answer(Record::from_rdata(
                    req.queries[0].name().clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(10, 1, 2, 3))),
                ));
                // Unbound answers an EDNS query with an OPT record.
                if req.edns.is_some() {
                    let mut edns = hickory_proto::op::Edns::new();
                    edns.set_max_payload(1232);
                    resp.edns = Some(edns);
                }
                udp_sock
                    .send_to(&resp.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let compiled =
            CompiledSnapshot::from_parts(1, 1, policy_meta(), SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.10".parse().unwrap();

        let edns_query = |id: u16| {
            let mut q = Message::query();
            q.metadata.id = id;
            q.metadata.recursion_desired = true;
            q.add_query(Query::query(
                Name::from_ascii("opt.example.").unwrap(),
                RecordType::A,
            ));
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(1232);
            q.edns = Some(edns);
            q.to_vec().unwrap()
        };

        // 1. An EDNS client (DO=0) fills the cache with an OPT-bearing answer.
        let first = runtime
            .handle_packet(&edns_query(1), client, false)
            .await
            .unwrap();
        assert!(Message::from_vec(&first).unwrap().edns.is_some());

        // 2. A client without EDNS must not receive an OPT record (RFC 6891 section 6.1.1).
        let plain = runtime
            .handle_packet(
                &make_query_wire(2, "opt.example.", RecordType::A),
                client,
                false,
            )
            .await
            .unwrap();
        let plain_msg = Message::from_vec(&plain).unwrap();
        assert_eq!(plain_msg.answers.len(), 1);
        assert!(
            plain_msg.edns.is_none(),
            "a non-EDNS client was served an OPT record from the cache"
        );

        // 3. An EDNS client served from the cache still gets its OPT record.
        let again = runtime
            .handle_packet(&edns_query(3), client, false)
            .await
            .unwrap();
        assert!(Message::from_vec(&again).unwrap().edns.is_some());
        assert_eq!(
            upstream_calls.load(Ordering::SeqCst),
            1,
            "answers 2 and 3 must be cache hits"
        );
    }

    #[tokio::test]
    async fn local_override_cname_chases_upstream_and_caches_target() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(300, Ipv4Addr::new(216, 239, 38, 120)).await;

        let meta = SnapshotMeta {
            rrl: RrlConfig::default(),
            reverse_zones: vec![],
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "lan".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            local_overrides: vec![LocalOverrideSpec {
                name: "www.google.com".into(),
                ttl: 120,
                a: vec![],
                aaaa: vec![],
                cname: Some("forcesafesearch.google.com.".into()),
                txt: vec![],
            }],
            whitelist_domains: vec![],
            custom_blocklist: vec![],
            default_block_ipv4: Some("103.180.196.169".into()),
            default_block_ipv6: None,
            block_ttl: 60,
        };
        let compiled = CompiledSnapshot::from_parts(1, 1, meta, SuffixTrieBuilder::new()).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.10".parse().unwrap();

        // 1. A query with RD=1 chases forcesafesearch.google.com. upstream.
        let r1 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(1, "www.google.com.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r1.answers.len(),
            2,
            "expected CNAME + chased A record, got {:?}",
            r1.answers
        );
        assert_eq!(
            r1.answers[0].data,
            RData::CNAME(CNAME(
                Name::from_ascii("forcesafesearch.google.com.").unwrap()
            ))
        );
        assert_eq!(
            r1.answers[1].name,
            Name::from_ascii("forcesafesearch.google.com.").unwrap()
        );
        assert_eq!(
            r1.answers[1].data,
            RData::A(A(Ipv4Addr::new(216, 239, 38, 120)))
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // 2. Second A query reuses L1 cache for chased target without hitting upstream again.
        let r2 = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(2, "www.google.com.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r2.answers.len(), 2);
        assert_eq!(
            r2.answers[1].data,
            RData::A(A(Ipv4Addr::new(216, 239, 38, 120)))
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // 3. Explicit CNAME query returns only CNAME without chasing.
        let r_cname = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(3, "www.google.com.", RecordType::CNAME),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_cname.answers.len(), 1);
        assert_eq!(
            r_cname.answers[0].data,
            RData::CNAME(CNAME(
                Name::from_ascii("forcesafesearch.google.com.").unwrap()
            ))
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        // 4. RD=0 skips chasing upstream and returns only CNAME.
        let mut rd0_msg = Message::query();
        rd0_msg.metadata.id = 4;
        rd0_msg.metadata.recursion_desired = false;
        rd0_msg.add_query(Query::query(
            Name::from_ascii("www.google.com.").unwrap(),
            RecordType::A,
        ));
        let r_rd0 = Message::from_vec(
            &runtime
                .handle_packet(&rd0_msg.to_vec().unwrap(), client, false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_rd0.answers.len(), 1);
        assert_eq!(up_calls.load(Ordering::SeqCst), 1);

        up_handle.abort();
    }

    #[tokio::test]
    async fn cname_chase_resolves_local_override_chain_and_stops_loops() {
        let (up_addr, up_calls, up_handle) =
            spawn_mock_upstream(120, Ipv4Addr::new(9, 9, 9, 9)).await;

        let meta = SnapshotMeta {
            rrl: RrlConfig::default(),
            reverse_zones: vec![],
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "lan".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            local_overrides: vec![
                LocalOverrideSpec {
                    name: "block.deka.net.id".into(),
                    ttl: 300,
                    a: vec!["103.180.196.169".into()],
                    aaaa: vec![],
                    cname: None,
                    txt: vec![],
                },
                LocalOverrideSpec {
                    name: "loop-a.test".into(),
                    ttl: 60,
                    a: vec![],
                    aaaa: vec![],
                    cname: Some("loop-b.test.".into()),
                    txt: vec![],
                },
                LocalOverrideSpec {
                    name: "loop-b.test".into(),
                    ttl: 60,
                    a: vec![],
                    aaaa: vec![],
                    cname: Some("loop-a.test.".into()),
                    txt: vec![],
                },
            ],
            whitelist_domains: vec![],
            custom_blocklist: vec![CustomBlockRuleSpec {
                domain: "cname.bad.test".into(),
                action: Some(BlockAction::Cname("block.deka.net.id.".into())),
            }],
            default_block_ipv4: Some("103.180.196.169".into()),
            default_block_ipv6: None,
            block_ttl: 60,
        };
        let mut rpz = SuffixTrieBuilder::new();
        rpz.insert("judi.test", 1);

        let compiled = CompiledSnapshot::from_parts(1, 1, meta, rpz).unwrap();
        let runtime = EdgeRuntime::new(
            compiled,
            UpstreamClient::new(up_addr, Duration::from_secs(2)),
            L1Cache::new(1024, 60),
            Arc::new(TelemetryRing::new(1024)),
        );
        let client: IpAddr = "192.168.88.10".parse().unwrap();

        // 1. BlockAction::Cname pointing to local override resolves CNAME + local A without hitting upstream.
        let blocked = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(1, "cname.bad.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            blocked.answers.len(),
            2,
            "expected CNAME + local override A, got {:?}",
            blocked.answers
        );
        assert_eq!(
            blocked.answers[0].data,
            RData::CNAME(CNAME(Name::from_ascii("block.deka.net.id.").unwrap()))
        );
        assert_eq!(
            blocked.answers[1].data,
            RData::A(A(Ipv4Addr::new(103, 180, 196, 169)))
        );
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // 2. CNAME loop terminates cleanly without hitting upstream or hanging.
        let looped = Message::from_vec(
            &runtime
                .handle_packet(
                    &make_query_wire(2, "loop-a.test.", RecordType::A),
                    client,
                    false,
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(looped.metadata.response_code, ResponseCode::NoError);
        assert!(looped.answers.len() <= MAX_CNAME_CHASE_DEPTH);
        assert_eq!(up_calls.load(Ordering::SeqCst), 0);

        // 3. Anti-leak invariant on BlockPageRedirect remains NODATA for AAAA/HTTPS/SVCB.
        for qt in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let leak = Message::from_vec(
                &runtime
                    .handle_packet(&make_query_wire(3, "judi.test.", qt), client, false)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(leak.metadata.response_code, ResponseCode::NoError);
            assert!(
                leak.answers.is_empty(),
                "expected anti-leak NODATA for {qt:?}"
            );
        }

        up_handle.abort();
    }
}
