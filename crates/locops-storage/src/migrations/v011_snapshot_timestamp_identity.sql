-- LOC-0072 polish: Identify gateway configuration snapshots purely by timestamp/id without sequential vN numbering,
-- and drop legacy pre-v010 rows lacking state_json so every retained snapshot carries full managed state.

CREATE TABLE gateway_config_snapshots_new (
    id TEXT PRIMARY KEY NOT NULL,
    timestamp_epoch_s INTEGER NOT NULL,
    config_hash TEXT NOT NULL,
    routes_json TEXT NOT NULL,
    caddyfile_preview TEXT NOT NULL,
    trigger_kind TEXT NOT NULL,
    label TEXT,
    note TEXT,
    is_active INTEGER NOT NULL DEFAULT 0,
    state_json TEXT
);

INSERT INTO gateway_config_snapshots_new (
    id,
    timestamp_epoch_s,
    config_hash,
    routes_json,
    caddyfile_preview,
    trigger_kind,
    label,
    note,
    is_active,
    state_json
)
SELECT
    id,
    timestamp_epoch_s,
    config_hash,
    routes_json,
    caddyfile_preview,
    trigger_kind,
    label,
    note,
    is_active,
    state_json
FROM gateway_config_snapshots
WHERE state_json IS NOT NULL;

DROP TABLE gateway_config_snapshots;
ALTER TABLE gateway_config_snapshots_new RENAME TO gateway_config_snapshots;

CREATE INDEX IF NOT EXISTS idx_gateway_snapshots_timestamp
    ON gateway_config_snapshots(timestamp_epoch_s DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_gateway_snapshots_active
    ON gateway_config_snapshots(is_active);
