-- Migration 004: TLS Certificate Registry (LOC-0042)
CREATE TABLE IF NOT EXISTS certificates (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    subject_cn TEXT NOT NULL,
    sans TEXT NOT NULL DEFAULT '[]',
    issuer TEXT NOT NULL,
    not_before_epoch_s INTEGER NOT NULL,
    not_after_epoch_s INTEGER NOT NULL,
    serial_number TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    key_algorithm TEXT NOT NULL,
    is_root_ca INTEGER NOT NULL DEFAULT 0,
    cert_path TEXT,
    key_ref TEXT,
    created_at_epoch_s INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_certificates_fingerprint ON certificates(fingerprint_sha256);
CREATE INDEX IF NOT EXISTS idx_certificates_subject_cn ON certificates(subject_cn);
