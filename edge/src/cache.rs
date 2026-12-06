use std::sync::Mutex;
use std::time::{Duration, Instant};

use ahash::{AHashMap, RandomState};

const NUM_SHARDS: usize = 64;

/// Lookup key partitioning cached DNS responses by policy profile, normalized QNAME,
/// QTYPE, and DNSSEC OK (`DO`) flag.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub policy_profile: u16,
    pub qname: String,
    pub qtype: u16,
    pub dnssec_ok: bool,
}

impl CacheKey {
    /// Creates a [`CacheKey`] normalizing `qname` to lowercase with trailing dots stripped.
    pub fn new(policy_profile: u16, qname: &str, qtype: u16, dnssec_ok: bool) -> Self {
        Self {
            policy_profile,
            qname: qname.trim_end_matches('.').to_lowercase(),
            qtype,
            dnssec_ok,
        }
    }
}

/// Result returned from an L1 cache hit or stale-fallback lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheLookup {
    pub wire: Vec<u8>,
    pub stale: bool,
    pub remaining_ttl: u32,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    wire: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
}

/// 64-shard profile-partitioned L1 hot cache with bounded per-shard eviction and serve-stale.
#[derive(Debug)]
pub struct L1Cache {
    shards: Vec<Mutex<AHashMap<CacheKey, CacheEntry>>>,
    shard_hasher: RandomState,
    shard_cap: usize,
    serve_stale_window: Duration,
}

impl L1Cache {
    /// Creates a new [`L1Cache`] bounded to `max_entries` across 64 shards.
    pub fn new(max_entries: usize, serve_stale_secs: u64) -> Self {
        let shard_cap = if max_entries == 0 {
            0
        } else {
            max_entries.div_ceil(NUM_SHARDS)
        };
        let shards = (0..NUM_SHARDS)
            .map(|_| Mutex::new(AHashMap::new()))
            .collect();
        Self {
            shards,
            shard_hasher: RandomState::new(),
            shard_cap,
            serve_stale_window: Duration::from_secs(serve_stale_secs),
        }
    }

    fn shard_index(&self, key: &CacheKey) -> usize {
        (self.shard_hasher.hash_one(key) as usize) % NUM_SHARDS
    }

    /// Returns a fresh (non-expired) cached entry with decremented remaining TTL.
    pub fn get(&self, key: &CacheKey, now: Instant) -> Option<CacheLookup> {
        let shard = self.shards[self.shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = shard.get(key)?;
        if now >= entry.expires_at {
            return None;
        }
        let remaining_ttl = (entry.expires_at - now)
            .as_secs()
            .max(1)
            .min(u32::MAX as u64) as u32;
        Some(CacheLookup {
            wire: entry.wire.clone(),
            stale: false,
            remaining_ttl,
        })
    }

    /// Returns an expired cached entry if it is still within the `serve_stale_secs` window.
    pub fn get_stale(&self, key: &CacheKey, now: Instant) -> Option<CacheLookup> {
        let shard = self.shards[self.shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = shard.get(key)?;
        if now < entry.expires_at {
            return None;
        }
        let within_window = match entry.expires_at.checked_add(self.serve_stale_window) {
            Some(deadline) => now < deadline,
            None => true,
        };
        if within_window {
            Some(CacheLookup {
                wire: entry.wire.clone(),
                stale: true,
                remaining_ttl: 0,
            })
        } else {
            None
        }
    }

    /// Inserts a DNS response into the cache unless `ttl_secs == 0` or `now + ttl_secs` overflows.
    pub fn insert(&self, key: CacheKey, wire: Vec<u8>, ttl_secs: u32, now: Instant) {
        if ttl_secs == 0 || self.shard_cap == 0 {
            return;
        }
        let Some(expires_at) = now.checked_add(Duration::from_secs(u64::from(ttl_secs))) else {
            return;
        };
        let mut shard = self.shards[self.shard_index(&key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if !shard.contains_key(&key) && shard.len() >= self.shard_cap {
            let window = self.serve_stale_window;
            shard.retain(|_, entry| match entry.expires_at.checked_add(window) {
                Some(deadline) => now < deadline,
                None => true,
            });

            while shard.len() >= self.shard_cap {
                if let Some(oldest_key) = shard
                    .iter()
                    .min_by_key(|(_, entry)| entry.inserted_at)
                    .map(|(k, _)| k.clone())
                {
                    shard.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }

        shard.insert(
            key,
            CacheEntry {
                wire,
                inserted_at: now,
                expires_at,
            },
        );
    }

    /// Removes all entries across all shards.
    pub fn flush(&self) {
        for shard in &self.shards {
            shard.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// Returns the total number of entries currently stored across all shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Returns `true` if the cache contains no entries.
    pub fn is_empty(&self) -> bool {
        self.shards
            .iter()
            .all(|shard| shard.lock().unwrap_or_else(|e| e.into_inner()).is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_partitions_by_policy_profile_and_supports_serve_stale() {
        let cache = L1Cache::new(1024, 60);
        let t0 = Instant::now();
        let k_pppoe = CacheKey::new(1, "example.com.", 1, false);
        let k_bypass = CacheKey::new(2, "example.com.", 1, false);

        cache.insert(k_pppoe.clone(), vec![1, 2, 3], 10, t0);
        assert!(
            cache.get(&k_bypass, t0).is_none(),
            "bypass profile must not see pppoe cache"
        );

        let hit = cache.get(&k_pppoe, t0 + Duration::from_secs(4)).unwrap();
        assert!(!hit.stale);
        assert_eq!(hit.remaining_ttl, 6);
        assert_eq!(hit.wire, vec![1, 2, 3]);

        // Expired after 12s -> get returns None, get_stale returns stale hit within 60s window
        assert!(cache.get(&k_pppoe, t0 + Duration::from_secs(12)).is_none());
        let stale = cache
            .get_stale(&k_pppoe, t0 + Duration::from_secs(12))
            .unwrap();
        assert!(stale.stale);
        assert_eq!(stale.remaining_ttl, 0);
        assert_eq!(stale.wire, vec![1, 2, 3]);

        // Past serve-stale window (75s) -> None
        assert!(
            cache
                .get_stale(&k_pppoe, t0 + Duration::from_secs(75))
                .is_none()
        );
    }

    #[test]
    fn cache_key_normalizes_case_trailing_dot_and_isolates_dnssec_ok() {
        let k1 = CacheKey::new(1, "ExAmPlE.COM.", 1, false);
        let k2 = CacheKey::new(1, "example.com", 1, false);
        let k3 = CacheKey::new(1, "example.com.", 1, true);
        assert_eq!(k1, k2);
        assert_eq!(k1.qname, "example.com");
        assert_ne!(k1, k3);

        let cache = L1Cache::new(1024, 30);
        let t0 = Instant::now();
        cache.insert(k1, vec![0xAA], 60, t0);

        assert!(cache.get(&k2, t0).is_some());
        assert!(
            cache.get(&k3, t0).is_none(),
            "dnssec_ok=true must not hit dnssec_ok=false entry"
        );
    }

    #[test]
    fn zero_ttl_insert_is_noop_and_flush_clears_all() {
        let cache = L1Cache::new(1024, 30);
        let t0 = Instant::now();
        let k_zero = CacheKey::new(1, "zero.example", 1, false);
        cache.insert(k_zero.clone(), vec![1], 0, t0);
        assert!(cache.get(&k_zero, t0).is_none());
        assert!(cache.get_stale(&k_zero, t0).is_none());
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);

        let k1 = CacheKey::new(1, "one.example", 1, false);
        let k2 = CacheKey::new(2, "two.example", 28, true);
        cache.insert(k1.clone(), vec![2], 30, t0);
        cache.insert(k2.clone(), vec![3], 30, t0);
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_empty());

        cache.flush();
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
        assert!(cache.get(&k1, t0).is_none());
        assert!(cache.get(&k2, t0).is_none());
    }

    #[test]
    fn bounded_eviction_prefers_past_stale_expired_then_oldest_inserted() {
        // 64 entries total => shard_cap = 1 per shard.
        let cache = L1Cache::new(64, 10);
        let t0 = Instant::now();

        // Find keys that map to the same shard so we deterministically trigger shard eviction.
        let base_key = CacheKey::new(1, "same-shard-0.example", 1, false);
        let mut same_shard_keys = vec![base_key.clone()];
        let mut idx = 1usize;
        while same_shard_keys.len() < 3 {
            let candidate = CacheKey::new(1, &format!("same-shard-{idx}.example"), 1, false);
            if cache.shard_index(&candidate) == cache.shard_index(&base_key) {
                same_shard_keys.push(candidate);
            }
            idx += 1;
        }

        // Insert key 0 at t0 with ttl=5s (stale deadline = t0 + 15s).
        cache.insert(same_shard_keys[0].clone(), vec![10], 5, t0);
        assert_eq!(cache.len(), 1);

        // At t0 + 20s (past serve-stale deadline), inserting key 1 evicts expired key 0.
        let t_past_stale = t0 + Duration::from_secs(20);
        cache.insert(same_shard_keys[1].clone(), vec![20], 60, t_past_stale);
        assert_eq!(cache.len(), 1);
        assert!(cache.get_stale(&same_shard_keys[0], t_past_stale).is_none());
        assert!(cache.get(&same_shard_keys[1], t_past_stale).is_some());

        // While key 1 is still fresh, inserting key 2 into the full shard evicts oldest inserted (key 1).
        let t_fresh = t_past_stale + Duration::from_secs(1);
        cache.insert(same_shard_keys[2].clone(), vec![30], 60, t_fresh);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&same_shard_keys[1], t_fresh).is_none());
        assert!(cache.get(&same_shard_keys[2], t_fresh).is_some());
    }

    #[test]
    fn subsecond_remaining_ttl_clamps_to_at_least_one_before_expiry() {
        let cache = L1Cache::new(128, 30);
        let t0 = Instant::now();
        let key = CacheKey::new(1, "subsec.example", 1, false);
        cache.insert(key.clone(), vec![9], 2, t0);

        let hit = cache
            .get(&key, t0 + Duration::from_millis(1500))
            .expect("entry with 500ms left should still be fresh");
        assert_eq!(hit.remaining_ttl, 1);

        assert!(cache.get(&key, t0 + Duration::from_secs(2)).is_none());
    }

    #[test]
    fn zero_capacity_cache_is_safe_noop() {
        let cache = L1Cache::new(0, 60);
        let t0 = Instant::now();
        let key = CacheKey::new(1, "disabled.example", 1, false);
        cache.insert(key.clone(), vec![1, 2], 60, t0);
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        assert!(cache.get(&key, t0).is_none());
        assert!(
            cache
                .get_stale(&key, t0 + Duration::from_secs(70))
                .is_none()
        );
    }
}
