-- Local-only pins of the leaf certificate each cluster peer first presented over mTLS.
-- Not replicated: every node pins what it saw itself, so a certificate forged later with a
-- leaked CA key cannot take over the identity of an existing node.
CREATE TABLE IF NOT EXISTS peer_cert_pins (
    node_id TEXT PRIMARY KEY,
    cert_sha256 TEXT NOT NULL,
    pinned_at INTEGER NOT NULL
);
