-- Migration 002: Domain Registry and DNS Diagnostics metadata

CREATE TABLE IF NOT EXISTS domains (
    domain TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    expected_ip TEXT,
    assigned_route_id TEXT REFERENCES routes(id) ON DELETE SET NULL,
    assigned_project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    notes TEXT,
    created_at_epoch_s INTEGER NOT NULL,
    last_diagnostic_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_domains_kind ON domains(kind);
CREATE INDEX IF NOT EXISTS idx_domains_assigned_route_id ON domains(assigned_route_id);
CREATE INDEX IF NOT EXISTS idx_domains_assigned_project_id ON domains(assigned_project_id);

