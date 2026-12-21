CREATE TABLE IF NOT EXISTS gateway_config_snapshots (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL UNIQUE,
    timestamp_epoch_s INTEGER NOT NULL,
    config_hash TEXT NOT NULL,
    routes_json TEXT NOT NULL,
    caddyfile_preview TEXT NOT NULL,
    trigger_kind TEXT NOT NULL,
    note TEXT,
    is_active INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_gateway_snapshots_version
    ON gateway_config_snapshots(version DESC);
