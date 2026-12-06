use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Single DNS query telemetry event emitted by the `deka-edge` hot path.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryEvent {
    pub ts: i64,
    pub client_ip: String,
    pub subnet_group: String,
    pub domain: String,
    pub qtype: String,
    pub rcode: String,
    pub action: String,
    pub rule_source: String,
    pub latency_us: u64,
    pub cache_hit: bool,
}

/// Cumulative atomic statistics snapshot returned over IPC.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeStatsSnapshot {
    pub total_queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub blocked_komdigi: u64,
    pub blocked_custom: u64,
    pub refused_count: u64,
    pub servfail_count: u64,
    pub rrl_drops: u64,
    pub rrl_slips: u64,
    pub reverse_auth_hits: u64,
    pub dropped_events: u64,
}

/// Non-blocking bounded telemetry ring buffer paired with atomic hot-path counters.
#[derive(Debug)]
pub struct TelemetryRing {
    queue: Mutex<VecDeque<QueryEvent>>,
    capacity: usize,
    dropped_events: AtomicU64,
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    blocked_komdigi: AtomicU64,
    blocked_custom: AtomicU64,
    refused_count: AtomicU64,
    servfail_count: AtomicU64,
    rrl_drops: AtomicU64,
    rrl_slips: AtomicU64,
    reverse_auth_hits: AtomicU64,
}

impl TelemetryRing {
    /// Creates a new [`TelemetryRing`] with queue capacity `capacity`.
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            dropped_events: AtomicU64::new(0),
            total_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            blocked_komdigi: AtomicU64::new(0),
            blocked_custom: AtomicU64::new(0),
            refused_count: AtomicU64::new(0),
            servfail_count: AtomicU64::new(0),
            rrl_drops: AtomicU64::new(0),
            rrl_slips: AtomicU64::new(0),
            reverse_auth_hits: AtomicU64::new(0),
        }
    }

    /// Attempts to push `event` without ever blocking the DNS packet hot path.
    ///
    /// Increments `dropped_events` and returns `false` if the ring is full or the mutex is contended.
    pub fn try_push(&self, event: QueryEvent) -> bool {
        if self.capacity == 0 {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match self.queue.try_lock() {
            Ok(mut guard) => {
                if guard.len() >= self.capacity {
                    self.dropped_events.fetch_add(1, Ordering::Relaxed);
                    false
                } else {
                    guard.push_back(event);
                    true
                }
            }
            Err(_) => {
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Drains up to `max` queued events and returns `(events, cumulative_dropped_events)`.
    pub fn drain(&self, max: usize) -> (Vec<QueryEvent>, u64) {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let n = max.min(guard.len());
        let events = guard.drain(..n).collect();
        drop(guard);
        (events, self.dropped_events.load(Ordering::Relaxed))
    }

    /// Increments the total queries counter.
    pub fn inc_total_queries(&self) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the cache hits counter.
    pub fn inc_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the cache misses counter.
    pub fn inc_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the Komdigi RPZ blocked counter.
    pub fn inc_blocked_komdigi(&self) {
        self.blocked_komdigi.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the custom blocklist blocked counter.
    pub fn inc_blocked_custom(&self) {
        self.blocked_custom.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the refused queries counter.
    pub fn inc_refused(&self) {
        self.refused_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the SERVFAIL counter.
    pub fn inc_servfail(&self) {
        self.servfail_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the RRL dropped packets counter.
    pub fn inc_rrl_drop(&self) {
        self.rrl_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the RRL TC=1 slip responses counter.
    pub fn inc_rrl_slip(&self) {
        self.rrl_slips.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the authoritative reverse DNS hit counter.
    pub fn inc_reverse_auth_hit(&self) {
        self.reverse_auth_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a point-in-time snapshot of all atomic telemetry counters.
    pub fn stats_snapshot(&self) -> EdgeStatsSnapshot {
        EdgeStatsSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            blocked_komdigi: self.blocked_komdigi.load(Ordering::Relaxed),
            blocked_custom: self.blocked_custom.load(Ordering::Relaxed),
            refused_count: self.refused_count.load(Ordering::Relaxed),
            servfail_count: self.servfail_count.load(Ordering::Relaxed),
            rrl_drops: self.rrl_drops.load(Ordering::Relaxed),
            rrl_slips: self.rrl_slips.load(Ordering::Relaxed),
            reverse_auth_hits: self.reverse_auth_hits.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(i: i64) -> QueryEvent {
        QueryEvent {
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
        }
    }

    #[test]
    fn ring_buffer_drops_safely_on_overflow_without_blocking() {
        let ring = TelemetryRing::new(4);
        for i in 0..10 {
            let pushed = ring.try_push(sample_event(i));
            assert_eq!(pushed, i < 4);
        }
        let (events, dropped) = ring.drain(10);
        assert_eq!(events.len(), 4);
        assert_eq!(dropped, 6);
        assert_eq!(events[0].domain, "d0.test");
        assert_eq!(events[3].domain, "d3.test");

        // After draining, new pushes succeed again while dropped remains cumulative.
        assert!(ring.try_push(sample_event(10)));
        let (events2, dropped2) = ring.drain(10);
        assert_eq!(events2.len(), 1);
        assert_eq!(dropped2, 6);
    }

    #[test]
    fn try_push_never_blocks_when_lock_is_held() {
        let ring = TelemetryRing::new(8);
        let _guard = ring.queue.lock().unwrap();

        let pushed = ring.try_push(sample_event(1));
        assert!(!pushed);
        drop(_guard);

        let (events, dropped) = ring.drain(8);
        assert!(events.is_empty());
        assert_eq!(dropped, 1);
        assert_eq!(ring.stats_snapshot().dropped_events, 1);
    }

    #[test]
    fn stats_snapshot_tracks_all_atomic_counters() {
        let ring = TelemetryRing::new(2);
        ring.inc_total_queries();
        ring.inc_total_queries();
        ring.inc_cache_hit();
        ring.inc_cache_miss();
        ring.inc_blocked_komdigi();
        ring.inc_blocked_custom();
        ring.inc_refused();
        ring.inc_servfail();
        ring.inc_rrl_drop();
        ring.inc_rrl_slip();
        ring.inc_reverse_auth_hit();

        assert!(ring.try_push(sample_event(1)));
        assert!(ring.try_push(sample_event(2)));
        assert!(!ring.try_push(sample_event(3)));

        let snap = ring.stats_snapshot();
        assert_eq!(
            snap,
            EdgeStatsSnapshot {
                total_queries: 2,
                cache_hits: 1,
                cache_misses: 1,
                blocked_komdigi: 1,
                blocked_custom: 1,
                refused_count: 1,
                servfail_count: 1,
                rrl_drops: 1,
                rrl_slips: 1,
                reverse_auth_hits: 1,
                dropped_events: 1,
            }
        );
    }

    #[test]
    fn zero_capacity_ring_drops_and_types_serialize_to_json() {
        let ring = TelemetryRing::new(0);
        assert!(!ring.try_push(sample_event(1)));
        let (events, dropped) = ring.drain(5);
        assert!(events.is_empty());
        assert_eq!(dropped, 1);

        let ev_json = serde_json::to_string(&sample_event(42)).expect("serialize QueryEvent");
        let ev_back: QueryEvent = serde_json::from_str(&ev_json).expect("deserialize QueryEvent");
        assert_eq!(ev_back, sample_event(42));

        let snap_json =
            serde_json::to_string(&ring.stats_snapshot()).expect("serialize EdgeStatsSnapshot");
        let snap_back: EdgeStatsSnapshot =
            serde_json::from_str(&snap_json).expect("deserialize EdgeStatsSnapshot");
        assert_eq!(snap_back, ring.stats_snapshot());
    }
}
