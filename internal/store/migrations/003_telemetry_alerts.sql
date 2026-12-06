CREATE TABLE IF NOT EXISTS node_metrics_raw (
    ts INTEGER PRIMARY KEY,
    qps REAL NOT NULL DEFAULT 0,
    l1_hit_ratio REAL NOT NULL DEFAULT 0,
    unbound_hit_ratio REAL NOT NULL DEFAULT 0,
    avg_latency_ms REAL NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    rrl_drops INTEGER NOT NULL DEFAULT 0,
    servfail_count INTEGER NOT NULL DEFAULT 0,
    dropped_events INTEGER NOT NULL DEFAULT 0,
    cpu_pct REAL NOT NULL DEFAULT 0,
    mem_used_mb REAL NOT NULL DEFAULT 0,
    mem_total_mb REAL NOT NULL DEFAULT 0,
    disk_used_pct REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node_metrics_5m (
    bucket_ts INTEGER PRIMARY KEY,
    qps_avg REAL NOT NULL DEFAULT 0,
    qps_max REAL NOT NULL DEFAULT 0,
    l1_hit_ratio REAL NOT NULL DEFAULT 0,
    unbound_hit_ratio REAL NOT NULL DEFAULT 0,
    avg_latency_ms REAL NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    rrl_drops INTEGER NOT NULL DEFAULT 0,
    servfail_count INTEGER NOT NULL DEFAULT 0,
    cpu_pct REAL NOT NULL DEFAULT 0,
    mem_used_mb REAL NOT NULL DEFAULT 0,
    disk_used_pct REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domain_hourly_stats (
    hour_ts INTEGER NOT NULL,
    domain TEXT NOT NULL,
    total_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    cache_hit_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    latency_sum_us INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, domain)
);

CREATE INDEX IF NOT EXISTS idx_domain_hourly_stats_domain ON domain_hourly_stats(domain, hour_ts);

CREATE TABLE IF NOT EXISTS client_hourly_stats (
    hour_ts INTEGER NOT NULL,
    client_ip TEXT NOT NULL,
    subnet_group TEXT NOT NULL DEFAULT '',
    total_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, client_ip)
);

CREATE TABLE IF NOT EXISTS subnet_hourly_stats (
    hour_ts INTEGER NOT NULL,
    subnet_group TEXT NOT NULL,
    total_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, subnet_group)
);

CREATE TABLE IF NOT EXISTS qtype_hourly_stats (
    hour_ts INTEGER NOT NULL,
    qtype TEXT NOT NULL,
    rcode TEXT NOT NULL,
    total_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, qtype, rcode)
);

CREATE TABLE IF NOT EXISTS query_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    client_ip TEXT NOT NULL,
    subnet_group TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    rcode TEXT NOT NULL,
    action TEXT NOT NULL,
    rule_source TEXT NOT NULL DEFAULT '',
    latency_us INTEGER NOT NULL DEFAULT 0,
    cache_hit INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_query_events_ts ON query_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_query_events_domain_ts ON query_events(domain, ts DESC);
CREATE INDEX IF NOT EXISTS idx_query_events_action_ts ON query_events(action, ts DESC);

CREATE TABLE IF NOT EXISTS alert_events (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    node_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    triggered_at INTEGER NOT NULL,
    resolved_at INTEGER NOT NULL DEFAULT 0,
    acked_by TEXT NOT NULL DEFAULT '',
    acked_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_alert_events_status_ts ON alert_events(status, triggered_at DESC);
