//! SQLite implementation of `DomainRepositoryPort`.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{DnsDiagnosticResult, DomainKind, DomainRegistryEntry};
use locops_core::domain::models::{DomainName, ProjectId, RouteId};
use locops_core::ports::DomainRepositoryPort;

/// SQLite-backed implementation of `DomainRepositoryPort`.
#[derive(Clone)]
pub struct SqliteDomainRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteDomainRepository {
    /// Creates a new `SqliteDomainRepository` backed by a shared SQLite connection.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }
}

fn domain_kind_to_str(kind: DomainKind) -> &'static str {
    match kind {
        DomainKind::Localhost => "localhost",
        DomainKind::LocalTld => "local_tld",
        DomainKind::PublicFqdn => "public_fqdn",
    }
}

fn domain_kind_from_str(s: &str) -> DomainKind {
    match s {
        "localhost" => DomainKind::Localhost,
        "local_tld" => DomainKind::LocalTld,
        _ => DomainKind::PublicFqdn,
    }
}

type DomainRowTuple = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
);

fn parse_domain_tuple(tuple: DomainRowTuple) -> Result<DomainRegistryEntry, AppError> {
    let (
        domain_raw,
        kind_raw,
        expected_ip_raw,
        assigned_route_id_raw,
        assigned_project_id_raw,
        notes,
        created_at_epoch_s,
        last_diagnostic_json,
    ) = tuple;

    let domain = DomainName::parse(&domain_raw)
        .map_err(|e| AppError::database(format!("corrupt domain in database: {e}")))?;

    let kind = domain_kind_from_str(&kind_raw);

    let expected_ip = match expected_ip_raw {
        Some(s) if !s.trim().is_empty() => match s.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(e) => {
                return Err(AppError::database(format!(
                    "invalid expected_ip '{s}' in database: {e}"
                )))
            }
        },
        _ => None,
    };

    let assigned_route_id = match assigned_route_id_raw {
        Some(s) if !s.trim().is_empty() => match RouteId::parse(&s) {
            Ok(id) => Some(id),
            Err(e) => {
                return Err(AppError::database(format!(
                    "invalid assigned_route_id '{s}' in database: {e}"
                )))
            }
        },
        _ => None,
    };

    let assigned_project_id = match assigned_project_id_raw {
        Some(s) if !s.trim().is_empty() => match ProjectId::parse(&s) {
            Ok(id) => Some(id),
            Err(e) => {
                return Err(AppError::database(format!(
                    "invalid assigned_project_id '{s}' in database: {e}"
                )))
            }
        },
        _ => None,
    };

    let last_diagnostic: Option<DnsDiagnosticResult> = match last_diagnostic_json {
        Some(s) if !s.trim().is_empty() => match serde_json::from_str(&s) {
            Ok(d) => Some(d),
            Err(e) => {
                return Err(AppError::database(format!(
                    "invalid diagnostic JSON in database for '{domain_raw}': {e}"
                )))
            }
        },
        _ => None,
    };

    Ok(DomainRegistryEntry {
        domain,
        kind,
        expected_ip,
        assigned_route_id,
        assigned_project_id,
        notes,
        created_at_epoch_s: created_at_epoch_s as u64,
        last_diagnostic,
    })
}

impl DomainRepositoryPort for SqliteDomainRepository {
    fn save(&self, entry: &DomainRegistryEntry) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::internal(format!("Database lock poisoned: {e}")))?;

        let expected_ip_str = entry.expected_ip.map(|ip| ip.to_string());
        let assigned_route_id_str = entry.assigned_route_id.map(|id| id.to_string());
        let assigned_project_id_str = entry.assigned_project_id.map(|id| id.to_string());
        let last_diag_json = entry
            .last_diagnostic
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| AppError::internal(format!("failed to serialize diagnostic JSON: {e}")))?;

        conn.execute(
            r#"
            INSERT INTO domains (
                domain, kind, expected_ip, assigned_route_id, assigned_project_id,
                notes, created_at_epoch_s, last_diagnostic_json
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(domain) DO UPDATE SET
                kind = excluded.kind,
                expected_ip = excluded.expected_ip,
                assigned_route_id = excluded.assigned_route_id,
                assigned_project_id = excluded.assigned_project_id,
                notes = excluded.notes,
                last_diagnostic_json = excluded.last_diagnostic_json;
            "#,
            params![
                entry.domain.as_str(),
                domain_kind_to_str(entry.kind),
                expected_ip_str,
                assigned_route_id_str,
                assigned_project_id_str,
                entry.notes,
                entry.created_at_epoch_s as i64,
                last_diag_json
            ],
        )
        .map_err(|e| AppError::database(format!("failed to save domain registry entry: {e}")))?;

        Ok(())
    }

    fn get_by_domain(&self, domain: &DomainName) -> Result<Option<DomainRegistryEntry>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::internal(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT domain, kind, expected_ip, assigned_route_id, assigned_project_id,
                       notes, created_at_epoch_s, last_diagnostic_json
                FROM domains
                WHERE domain = ?1;
                "#,
            )
            .map_err(|e| AppError::database(format!("prepare error: {e}")))?;

        let row: Option<DomainRowTuple> = stmt
            .query_row(params![domain.as_str()], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })
            .optional()
            .map_err(|e| AppError::database(format!("query error: {e}")))?;

        match row {
            Some(tuple) => Ok(Some(parse_domain_tuple(tuple)?)),
            None => Ok(None),
        }
    }

    fn list_all(&self) -> Result<Vec<DomainRegistryEntry>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::internal(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT domain, kind, expected_ip, assigned_route_id, assigned_project_id,
                       notes, created_at_epoch_s, last_diagnostic_json
                FROM domains
                ORDER BY domain ASC;
                "#,
            )
            .map_err(|e| AppError::database(format!("prepare error: {e}")))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })
            .map_err(|e| AppError::database(format!("query_map error: {e}")))?;

        let mut list = Vec::new();
        for row in rows {
            let tuple = row.map_err(|e| AppError::database(format!("row mapping error: {e}")))?;
            list.push(parse_domain_tuple(tuple)?);
        }

        Ok(list)
    }

    fn delete(&self, domain: &DomainName) -> Result<bool, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::internal(format!("Database lock poisoned: {e}")))?;

        let affected = conn
            .execute(
                "DELETE FROM domains WHERE domain = ?1;",
                params![domain.as_str()],
            )
            .map_err(|e| AppError::database(format!("delete error: {e}")))?;

        Ok(affected > 0)
    }

    fn update_diagnostic(
        &self,
        domain: &DomainName,
        result: &DnsDiagnosticResult,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AppError::internal(format!("Database lock poisoned: {e}")))?;

        let json_str = serde_json::to_string(result)
            .map_err(|e| AppError::internal(format!("failed to serialize diagnostic JSON: {e}")))?;

        let affected = conn
            .execute(
                "UPDATE domains SET last_diagnostic_json = ?1 WHERE domain = ?2;",
                params![json_str, domain.as_str()],
            )
            .map_err(|e| AppError::database(format!("update diagnostic error: {e}")))?;

        if affected == 0 {
            Err(AppError::not_found(format!(
                "domain '{}' not found in registry",
                domain.as_str()
            )))
        } else {
            Ok(())
        }
    }
}
