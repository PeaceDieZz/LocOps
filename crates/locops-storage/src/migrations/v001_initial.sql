-- Migration 001: Initial schema for projects, routes, and change audit records

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT,
    created_at_epoch_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    tls_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_epoch_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS change_records (
    id TEXT PRIMARY KEY,
    timestamp_epoch_s INTEGER NOT NULL,
    actor TEXT NOT NULL,
    target_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_routes_project_id ON routes(project_id);
CREATE INDEX IF NOT EXISTS idx_routes_domain ON routes(domain);
CREATE INDEX IF NOT EXISTS idx_change_records_target_id ON change_records(target_id);
CREATE INDEX IF NOT EXISTS idx_change_records_timestamp ON change_records(timestamp_epoch_s);
