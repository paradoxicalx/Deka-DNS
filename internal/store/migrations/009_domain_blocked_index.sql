CREATE INDEX IF NOT EXISTS idx_domain_hourly_stats_blocked_hour
    ON domain_hourly_stats(hour_ts, domain)
    WHERE blocked_count > 0;
