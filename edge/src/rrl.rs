use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ahash::{AHashMap, RandomState};
use arc_swap::ArcSwap;

use crate::snapshot::RrlConfig;

const NUM_SHARDS: usize = 64;
const DEFAULT_MAX_ENTRIES_PER_SHARD: usize = 4096;
const IDLE_EVICT_AGE: Duration = Duration::from_secs(60);

/// Decision returned by [`RrlLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrlDecision {
    Allow,
    SlipTruncate,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BucketKey {
    IpV4(u32),
    PrefixV4(u32),
    IpV6(u128),
    PrefixV6(u128),
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// 64-shard token-bucket ingress RRL / Anti-DDoS rate limiter.
#[derive(Debug)]
pub struct RrlLimiter {
    config: ArcSwap<RrlConfig>,
    shards: Vec<Mutex<AHashMap<BucketKey, TokenBucket>>>,
    shard_hasher: RandomState,
    slip_counter: AtomicU64,
    max_entries_per_shard: usize,
}

impl RrlLimiter {
    /// Creates a new [`RrlLimiter`] initialized with `config`.
    pub fn new(config: RrlConfig) -> Self {
        Self::with_max_entries_per_shard(config, DEFAULT_MAX_ENTRIES_PER_SHARD)
    }

    fn with_max_entries_per_shard(config: RrlConfig, max_entries_per_shard: usize) -> Self {
        let shards = (0..NUM_SHARDS)
            .map(|_| Mutex::new(AHashMap::new()))
            .collect();
        Self {
            config: ArcSwap::from_pointee(config),
            shards,
            shard_hasher: RandomState::new(),
            slip_counter: AtomicU64::new(0),
            max_entries_per_shard: max_entries_per_shard.max(1),
        }
    }

    /// Atomically swaps in a new [`RrlConfig`] without dropping existing buckets.
    pub fn update_config(&self, config: RrlConfig) {
        self.config.store(Arc::new(config));
    }

    /// Evaluates per-IP and per-prefix token buckets for `client_ip` at `now`.
    pub fn check(&self, client_ip: IpAddr, is_tcp: bool, now: Instant) -> RrlDecision {
        let cfg = self.config.load();
        if !cfg.enabled {
            return RrlDecision::Allow;
        }

        let norm_ip = normalize_ip(client_ip);
        let (ip_key, prefix_key) = build_keys(norm_ip, cfg.ipv4_prefix_len, cfg.ipv6_prefix_len);

        let ip_limit = (cfg.per_ip_qps > 0).then_some((ip_key, cfg.per_ip_qps));
        let prefix_limit = (cfg.per_prefix_qps > 0).then_some((prefix_key, cfg.per_prefix_qps));
        let capacity = f64::from(cfg.burst.max(1));

        let allowed = match (ip_limit, prefix_limit) {
            (None, None) => true,
            (Some((key, qps)), None) | (None, Some((key, qps))) => {
                let shard = self.shard_index(&key);
                let mut map = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
                let bucket = refill_or_insert(
                    &mut map,
                    key,
                    capacity,
                    qps,
                    now,
                    self.max_entries_per_shard,
                );
                if bucket.tokens >= 1.0 {
                    bucket.tokens -= 1.0;
                    true
                } else {
                    false
                }
            }
            (Some((ip_k, ip_qps)), Some((pfx_k, pfx_qps))) => {
                self.check_both(ip_k, ip_qps, pfx_k, pfx_qps, capacity, now)
            }
        };

        if allowed {
            RrlDecision::Allow
        } else {
            self.rate_limit_decision(is_tcp, cfg.slip_ratio)
        }
    }

    fn check_both(
        &self,
        ip_key: BucketKey,
        ip_qps: u32,
        pfx_key: BucketKey,
        pfx_qps: u32,
        capacity: f64,
        now: Instant,
    ) -> bool {
        let s_ip = self.shard_index(&ip_key);
        let s_pfx = self.shard_index(&pfx_key);

        if s_ip == s_pfx {
            let mut map = self.shards[s_ip].lock().unwrap_or_else(|e| e.into_inner());
            let ip_ok = refill_or_insert(
                &mut map,
                ip_key,
                capacity,
                ip_qps,
                now,
                self.max_entries_per_shard,
            )
            .tokens
                >= 1.0;
            if !ip_ok {
                return false;
            }
            let pfx_ok = refill_or_insert(
                &mut map,
                pfx_key,
                capacity,
                pfx_qps,
                now,
                self.max_entries_per_shard,
            )
            .tokens
                >= 1.0;
            if !pfx_ok {
                return false;
            }
            if let Some(b) = map.get_mut(&ip_key) {
                b.tokens -= 1.0;
            }
            if let Some(b) = map.get_mut(&pfx_key) {
                b.tokens -= 1.0;
            }
            return true;
        }

        // Acquire shard locks in strict ascending shard index order to guarantee deadlock freedom.
        let (lo, hi) = if s_ip < s_pfx {
            (s_ip, s_pfx)
        } else {
            (s_pfx, s_ip)
        };
        let mut g_lo = self.shards[lo].lock().unwrap_or_else(|e| e.into_inner());
        let mut g_hi = self.shards[hi].lock().unwrap_or_else(|e| e.into_inner());
        let (ip_map, pfx_map) = if s_ip < s_pfx {
            (&mut *g_lo, &mut *g_hi)
        } else {
            (&mut *g_hi, &mut *g_lo)
        };

        let ip_bucket = refill_or_insert(
            ip_map,
            ip_key,
            capacity,
            ip_qps,
            now,
            self.max_entries_per_shard,
        );
        if ip_bucket.tokens < 1.0 {
            return false;
        }
        let pfx_bucket = refill_or_insert(
            pfx_map,
            pfx_key,
            capacity,
            pfx_qps,
            now,
            self.max_entries_per_shard,
        );
        if pfx_bucket.tokens < 1.0 {
            return false;
        }

        ip_bucket.tokens -= 1.0;
        pfx_bucket.tokens -= 1.0;
        true
    }

    fn rate_limit_decision(&self, is_tcp: bool, slip_ratio: u32) -> RrlDecision {
        if is_tcp || slip_ratio == 0 {
            return RrlDecision::Drop;
        }
        let n = self
            .slip_counter
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if n.is_multiple_of(u64::from(slip_ratio)) {
            RrlDecision::SlipTruncate
        } else {
            RrlDecision::Drop
        }
    }

    #[inline]
    fn shard_index(&self, key: &BucketKey) -> usize {
        (self.shard_hasher.hash_one(key) as usize) & (NUM_SHARDS - 1)
    }
}

#[inline]
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[inline]
fn build_keys(ip: IpAddr, ipv4_prefix_len: u8, ipv6_prefix_len: u8) -> (BucketKey, BucketKey) {
    match ip {
        IpAddr::V4(v4) => (
            BucketKey::IpV4(u32::from(v4)),
            BucketKey::PrefixV4(mask_v4(v4, ipv4_prefix_len)),
        ),
        IpAddr::V6(v6) => (
            BucketKey::IpV6(u128::from(v6)),
            BucketKey::PrefixV6(mask_v6(v6, ipv6_prefix_len)),
        ),
    }
}

#[inline]
fn mask_v4(addr: Ipv4Addr, prefix_len: u8) -> u32 {
    let bits = u32::from(addr);
    let len = prefix_len.min(32);
    if len == 0 {
        0
    } else {
        bits & (!0u32 << (32 - len))
    }
}

#[inline]
fn mask_v6(addr: Ipv6Addr, prefix_len: u8) -> u128 {
    let bits = u128::from(addr);
    let len = prefix_len.min(128);
    if len == 0 {
        0
    } else {
        bits & (!0u128 << (128 - len))
    }
}

fn refill_or_insert(
    map: &mut AHashMap<BucketKey, TokenBucket>,
    key: BucketKey,
    capacity: f64,
    qps: u32,
    now: Instant,
    max_entries: usize,
) -> &mut TokenBucket {
    if !map.contains_key(&key) {
        evict_if_full(map, now, max_entries);
    }
    let bucket = map.entry(key).or_insert(TokenBucket {
        tokens: capacity,
        last_refill: now,
    });
    let elapsed = now
        .saturating_duration_since(bucket.last_refill)
        .as_secs_f64();
    if elapsed > 0.0 {
        bucket.tokens = (bucket.tokens + elapsed * f64::from(qps)).min(capacity);
        bucket.last_refill = now;
    } else {
        bucket.tokens = bucket.tokens.min(capacity);
    }
    bucket
}

fn evict_if_full(map: &mut AHashMap<BucketKey, TokenBucket>, now: Instant, max_entries: usize) {
    if map.len() < max_entries {
        return;
    }
    map.retain(|_, b| now.saturating_duration_since(b.last_refill) < IDLE_EVICT_AGE);
    if map.len() < max_entries {
        return;
    }
    // Under sustained spoofed-IP DDoS, evict oldest 1/8th of buckets to keep shard bounded.
    let remove_count = (map.len() / 8).max(1);
    let mut entries: Vec<(BucketKey, Instant)> =
        map.iter().map(|(&k, b)| (k, b.last_refill)).collect();
    if remove_count < entries.len() {
        entries.select_nth_unstable_by_key(remove_count, |&(_, ts)| ts);
        for &(k, _) in &entries[..remove_count] {
            map.remove(&k);
        }
    } else {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(matches!(
            (d3, d4),
            (RrlDecision::Drop, RrlDecision::SlipTruncate)
                | (RrlDecision::SlipTruncate, RrlDecision::Drop)
        ));
        // TCP never receives UDP SlipTruncate
        assert_ne!(limiter.check(ip, true, t0), RrlDecision::SlipTruncate);
        // After 1 second refill -> Allow again
        assert_eq!(
            limiter.check(ip, false, t0 + Duration::from_secs(1)),
            RrlDecision::Allow
        );
    }

    #[test]
    fn disabled_rrl_always_allows() {
        let limiter = RrlLimiter::new(RrlConfig {
            enabled: false,
            per_ip_qps: 1,
            per_prefix_qps: 1,
            burst: 1,
            slip_ratio: 1,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let t0 = Instant::now();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        for _ in 0..20 {
            assert_eq!(limiter.check(ip, false, t0), RrlDecision::Allow);
        }
    }

    #[test]
    fn per_prefix_limit_applies_across_ips_and_v4_mapped_v6() {
        let limiter = RrlLimiter::new(RrlConfig {
            enabled: true,
            per_ip_qps: 100,
            per_prefix_qps: 2,
            burst: 2,
            slip_ratio: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let t0 = Instant::now();
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "::ffff:198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();
        let other_prefix: IpAddr = "198.51.101.1".parse().unwrap();

        assert_eq!(limiter.check(ip1, false, t0), RrlDecision::Allow);
        assert_eq!(limiter.check(ip2, false, t0), RrlDecision::Allow);
        // Same /24 prefix exhausted -> Drop (since slip_ratio = 0)
        assert_eq!(limiter.check(ip3, false, t0), RrlDecision::Drop);
        // Different /24 prefix still allowed
        assert_eq!(limiter.check(other_prefix, false, t0), RrlDecision::Allow);

        // IPv6 /56 prefix bucket
        let v6_a: IpAddr = "2001:db8:0:100::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:0:1ff::2".parse().unwrap();
        let v6_c: IpAddr = "2001:db8:0:100::3".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:0:200::1".parse().unwrap();

        assert_eq!(limiter.check(v6_a, false, t0), RrlDecision::Allow);
        assert_eq!(limiter.check(v6_b, false, t0), RrlDecision::Allow);
        assert_eq!(limiter.check(v6_c, false, t0), RrlDecision::Drop);
        assert_eq!(limiter.check(v6_other, false, t0), RrlDecision::Allow);
    }

    #[test]
    fn update_config_toggles_and_updates_limits_live() {
        let limiter = RrlLimiter::new(RrlConfig {
            enabled: true,
            per_ip_qps: 1,
            per_prefix_qps: 100,
            burst: 1,
            slip_ratio: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let t0 = Instant::now();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();

        assert_eq!(limiter.check(ip, false, t0), RrlDecision::Allow);
        assert_eq!(limiter.check(ip, false, t0), RrlDecision::Drop);

        // Disable live -> immediately allows
        limiter.update_config(RrlConfig {
            enabled: false,
            ..RrlConfig::default()
        });
        assert_eq!(limiter.check(ip, false, t0), RrlDecision::Allow);

        // Re-enable with higher burst/qps and slip_ratio = 1
        limiter.update_config(RrlConfig {
            enabled: true,
            per_ip_qps: 1,
            per_prefix_qps: 100,
            burst: 2,
            slip_ratio: 1,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(limiter.check(ip, false, t1), RrlDecision::Allow);
        assert_eq!(limiter.check(ip, false, t1), RrlDecision::Allow);
        assert_eq!(limiter.check(ip, false, t1), RrlDecision::SlipTruncate);
    }

    #[test]
    fn noisy_neighbor_rate_limited_by_ip_does_not_starve_prefix_bucket() {
        let limiter = RrlLimiter::new(RrlConfig {
            enabled: true,
            per_ip_qps: 1,
            per_prefix_qps: 10,
            burst: 2,
            slip_ratio: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let t0 = Instant::now();
        let noisy: IpAddr = "192.168.10.99".parse().unwrap();
        let neighbor: IpAddr = "192.168.10.2".parse().unwrap();

        assert_eq!(limiter.check(noisy, false, t0), RrlDecision::Allow);
        assert_eq!(limiter.check(noisy, false, t0), RrlDecision::Allow);

        // After 200ms: noisy IP has 0.2 tokens (still rate-limited), while /24 prefix refilled +2.0 tokens.
        // Flooding from noisy IP must NOT consume prefix tokens.
        let t1 = t0 + Duration::from_millis(200);
        for _ in 0..20 {
            assert_eq!(limiter.check(noisy, false, t1), RrlDecision::Drop);
        }
        assert_eq!(limiter.check(neighbor, false, t1), RrlDecision::Allow);
    }

    #[test]
    fn shard_eviction_caps_memory_under_spoofed_ip_flood() {
        let max_per_shard = 8;
        let limiter = RrlLimiter::with_max_entries_per_shard(
            RrlConfig {
                enabled: true,
                per_ip_qps: 10,
                per_prefix_qps: 0,
                burst: 5,
                slip_ratio: 0,
                ipv4_prefix_len: 24,
                ipv6_prefix_len: 56,
            },
            max_per_shard,
        );
        let t0 = Instant::now();
        for i in 0..2000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
            let _ = limiter.check(ip, false, t0 + Duration::from_micros(u64::from(i)));
        }
        for shard in &limiter.shards {
            assert!(shard.lock().unwrap().len() <= max_per_shard);
        }

        // Also verify extreme prefix lengths (0, 32, 128, >128) never panic
        limiter.update_config(RrlConfig {
            enabled: true,
            per_ip_qps: 10,
            per_prefix_qps: 10,
            burst: 5,
            slip_ratio: 0,
            ipv4_prefix_len: 0,
            ipv6_prefix_len: 200,
        });
        assert_eq!(
            limiter.check("1.2.3.4".parse().unwrap(), false, t0),
            RrlDecision::Allow
        );
        assert_eq!(
            limiter.check("2001:db8::1".parse().unwrap(), false, t0),
            RrlDecision::Allow
        );
    }
}
