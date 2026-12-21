//! SQLite implementation of `CertificateRepositoryPort` (LOC-0042).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

use locops_core::domain::app_error::AppError;
use locops_core::domain::certificates::{CertificateMetadata, CertificateSource};
use locops_core::ports::CertificateRepositoryPort;

/// SQLite-backed implementation of `CertificateRepositoryPort`.
#[derive(Clone)]
pub struct SqliteCertificateRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteCertificateRepository {
    /// Creates a new `SqliteCertificateRepository` backed by a shared SQLite connection.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }
}

fn source_to_str(source: CertificateSource) -> &'static str {
    match source {
        CertificateSource::CaddyInternalCa => "caddy_internal_ca",
        CertificateSource::CaddyAcme => "caddy_acme",
        CertificateSource::CustomImported => "custom_imported",
        CertificateSource::SelfSigned => "self_signed",
    }
}

fn source_from_str(s: &str) -> CertificateSource {
    match s {
        "caddy_internal_ca" => CertificateSource::CaddyInternalCa,
        "caddy_acme" => CertificateSource::CaddyAcme,
        "self_signed" => CertificateSource::SelfSigned,
        _ => CertificateSource::CustomImported,
    }
}

type CertRowTuple = (
    String,         // id
    String,         // source
    String,         // subject_cn
    String,         // sans (JSON)
    String,         // issuer
    i64,            // not_before_epoch_s
    i64,            // not_after_epoch_s
    String,         // serial_number
    String,         // fingerprint_sha256
    String,         // key_algorithm
    i64,            // is_root_ca (0/1)
    Option<String>, // cert_path
    Option<String>, // key_ref
    i64,            // created_at_epoch_s
);

fn parse_cert_tuple(tuple: CertRowTuple) -> Result<CertificateMetadata, AppError> {
    let (
        id,
        source_raw,
        subject_cn,
        sans_json,
        issuer,
        not_before_epoch_s,
        not_after_epoch_s,
        serial_number,
        fingerprint_sha256,
        key_algorithm,
        is_root_ca_int,
        cert_path,
        key_ref,
        created_at_epoch_s,
    ) = tuple;

    let source = source_from_str(&source_raw);
    let sans: Vec<String> = serde_json::from_str(&sans_json).unwrap_or_default();
    let is_root_ca = is_root_ca_int != 0;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let (status, days_until_expiry) =
        CertificateMetadata::evaluate_expiry(not_before_epoch_s, not_after_epoch_s, now, true);

    Ok(CertificateMetadata {
        id,
        source,
        subject_cn,
        sans,
        issuer,
        not_before_epoch_s,
        not_after_epoch_s,
        serial_number,
        fingerprint_sha256,
        key_algorithm,
        is_root_ca,
        status,
        days_until_expiry,
        in_use_by_routes: Vec::new(),
        cert_path,
        key_ref,
        created_at_epoch_s,
    })
}

impl CertificateRepositoryPort for SqliteCertificateRepository {
    fn save(&self, cert: &CertificateMetadata) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("failed to acquire lock: {e}")))?;

        let sans_json = serde_json::to_string(&cert.sans).unwrap_or_else(|_| "[]".to_string());
        let source_str = source_to_str(cert.source);
        let is_root_ca_int = if cert.is_root_ca { 1 } else { 0 };

        conn.execute(
            r#"
            INSERT OR REPLACE INTO certificates (
                id, source, subject_cn, sans, issuer,
                not_before_epoch_s, not_after_epoch_s, serial_number,
                fingerprint_sha256, key_algorithm, is_root_ca,
                cert_path, key_ref, created_at_epoch_s
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            "#,
            params![
                cert.id,
                source_str,
                cert.subject_cn,
                sans_json,
                cert.issuer,
                cert.not_before_epoch_s,
                cert.not_after_epoch_s,
                cert.serial_number,
                cert.fingerprint_sha256,
                cert.key_algorithm,
                is_root_ca_int,
                cert.cert_path,
                cert.key_ref,
                cert.created_at_epoch_s,
            ],
        )
        .map_err(|e| AppError::database(format!("failed to save certificate: {e}")))?;

        Ok(())
    }

    fn get_by_id(&self, id: &str) -> Result<Option<CertificateMetadata>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("failed to acquire lock: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                    id, source, subject_cn, sans, issuer,
                    not_before_epoch_s, not_after_epoch_s, serial_number,
                    fingerprint_sha256, key_algorithm, is_root_ca,
                    cert_path, key_ref, created_at_epoch_s
                FROM certificates
                WHERE id = ?1
                "#,
            )
            .map_err(|e| AppError::database(format!("failed to prepare statement: {e}")))?;

        let row_opt = stmt
            .query_row(params![id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                ))
            })
            .optional()
            .map_err(|e| AppError::database(format!("failed to query certificate: {e}")))?;

        row_opt.map(parse_cert_tuple).transpose()
    }

    fn get_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<CertificateMetadata>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("failed to acquire lock: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                    id, source, subject_cn, sans, issuer,
                    not_before_epoch_s, not_after_epoch_s, serial_number,
                    fingerprint_sha256, key_algorithm, is_root_ca,
                    cert_path, key_ref, created_at_epoch_s
                FROM certificates
                WHERE fingerprint_sha256 = ?1
                "#,
            )
            .map_err(|e| AppError::database(format!("failed to prepare statement: {e}")))?;

        let row_opt = stmt
            .query_row(params![fingerprint], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                ))
            })
            .optional()
            .map_err(|e| AppError::database(format!("failed to query certificate: {e}")))?;

        row_opt.map(parse_cert_tuple).transpose()
    }

    fn list_all(&self) -> Result<Vec<CertificateMetadata>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("failed to acquire lock: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                    id, source, subject_cn, sans, issuer,
                    not_before_epoch_s, not_after_epoch_s, serial_number,
                    fingerprint_sha256, key_algorithm, is_root_ca,
                    cert_path, key_ref, created_at_epoch_s
                FROM certificates
                ORDER BY not_after_epoch_s ASC
                "#,
            )
            .map_err(|e| AppError::database(format!("failed to prepare statement: {e}")))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                ))
            })
            .map_err(|e| AppError::database(format!("failed to list certificates: {e}")))?;

        let mut result = Vec::new();
        for row_result in rows {
            let tuple =
                row_result.map_err(|e| AppError::database(format!("failed to read row: {e}")))?;
            result.push(parse_cert_tuple(tuple)?);
        }

        Ok(result)
    }

    fn delete(&self, id: &str) -> Result<bool, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("failed to acquire lock: {e}")))?;

        let affected = conn
            .execute("DELETE FROM certificates WHERE id = ?1", params![id])
            .map_err(|e| AppError::database(format!("failed to delete certificate: {e}")))?;

        Ok(affected > 0)
    }
}
