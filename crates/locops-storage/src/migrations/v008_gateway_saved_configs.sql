CREATE TABLE IF NOT EXISTS gateway_saved_configs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    source_format TEXT NOT NULL DEFAULT 'caddyfile',
    raw_content TEXT NOT NULL,
    routes_json TEXT NOT NULL,
    preserved_directives_json TEXT NOT NULL DEFAULT '[]',
    config_hash TEXT NOT NULL,
    created_at_epoch_s INTEGER NOT NULL,
    updated_at_epoch_s INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gateway_saved_configs_updated
    ON gateway_saved_configs (updated_at_epoch_s DESC);
