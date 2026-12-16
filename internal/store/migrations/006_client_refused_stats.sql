ALTER TABLE client_hourly_stats ADD COLUMN refused_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE client_hourly_stats ADD COLUMN last_seen_ts INTEGER NOT NULL DEFAULT 0;
