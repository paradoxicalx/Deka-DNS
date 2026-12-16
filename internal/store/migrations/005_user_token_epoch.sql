-- Per-user session epoch. Logging out raises it, which invalidates every session issued before.
-- It only ever grows and is merged with max() across the cluster, independently of the row's
-- last-writer-wins clock, so a concurrent edit can never bring a revoked session back.
ALTER TABLE users ADD COLUMN token_epoch INTEGER NOT NULL DEFAULT 0;
