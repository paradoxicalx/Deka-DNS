CREATE TABLE IF NOT EXISTS komdigi_sync_state (
    zone TEXT PRIMARY KEY,
    soa_serial INTEGER NOT NULL DEFAULT 0,
    domain_count INTEGER NOT NULL DEFAULT 0,
    last_sync_at INTEGER NOT NULL DEFAULT 0,
    last_sync_mode TEXT NOT NULL DEFAULT '',
    source_node_id TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    bundle_sha256 TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS unbound_snapshots (
    id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    config_text TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_unbound_snapshots_created_at ON unbound_snapshots(created_at DESC);
