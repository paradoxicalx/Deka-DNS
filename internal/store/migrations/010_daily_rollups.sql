-- Per-day copies of the hourly domain and client rollups, built in the background for closed UTC days.
-- A day is used by queries only while telemetry_daily_days marks it as built.
CREATE TABLE IF NOT EXISTS telemetry_daily_days (
    day_ts INTEGER PRIMARY KEY,
    built INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domain_daily_stats (
    day_ts INTEGER NOT NULL,
    domain TEXT NOT NULL,
    total_count INTEGER NOT NULL,
    blocked_count INTEGER NOT NULL,
    cache_hit_count INTEGER NOT NULL,
    error_count INTEGER NOT NULL,
    latency_sum_us INTEGER NOT NULL,
    PRIMARY KEY (day_ts, domain)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS client_daily_stats (
    day_ts INTEGER NOT NULL,
    client_ip TEXT NOT NULL,
    subnet_group TEXT NOT NULL,
    total_count INTEGER NOT NULL,
    blocked_count INTEGER NOT NULL,
    error_count INTEGER NOT NULL,
    PRIMARY KEY (day_ts, client_ip)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS telemetry_hourly_totals (
    hour_ts INTEGER PRIMARY KEY,
    total_count INTEGER NOT NULL,
    blocked_count INTEGER NOT NULL,
    cache_hit_count INTEGER NOT NULL,
    error_count INTEGER NOT NULL,
    latency_sum_us INTEGER NOT NULL
);
