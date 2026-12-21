//! SQLite implementation of RouteRepositoryPort.

use rusqlite::{params, Connection, OptionalExtension};
use std::sync::{Arc, Mutex};

use locops_core::domain::errors::DomainError;
use locops_core::domain::models::{
    DomainName, HeaderRule, ProjectId, Route, RouteId, RouteStatus, TlsMode, UpstreamTarget,
};
use locops_core::ports::RouteRepositoryPort;

/// SQLite-backed implementation of `RouteRepositoryPort`.
#[derive(Clone)]
pub struct SqliteRouteRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteRouteRepository {
    /// Creates a new `SqliteRouteRepository` backed by a shared SQLite connection.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }
}

fn tls_mode_to_str(mode: TlsMode) -> &'static str {
    match mode {
        TlsMode::Auto => "auto",
        TlsMode::InternalCa => "internal_ca",
        TlsMode::CustomCert => "custom_cert",
        TlsMode::Disabled => "disabled",
    }
}

fn tls_mode_from_str(s: &str) -> TlsMode {
    match s {
        "auto" => TlsMode::Auto,
        "internal_ca" => TlsMode::InternalCa,
        "custom_cert" => TlsMode::CustomCert,
        "disabled" => TlsMode::Disabled,
        _ => TlsMode::Auto,
    }
}

fn route_status_to_str(status: RouteStatus) -> &'static str {
    match status {
        RouteStatus::Active => "active",
        RouteStatus::Inactive => "inactive",
        RouteStatus::Degraded => "degraded",
        RouteStatus::Error => "error",
    }
}

fn route_status_from_str(s: &str) -> RouteStatus {
    match s {
        "active" => RouteStatus::Active,
        "degraded" => RouteStatus::Degraded,
        "error" => RouteStatus::Error,
        _ => RouteStatus::Inactive,
    }
}

type RouteRowTuple = (
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    i64,
    i64,
    String,
);

fn parse_route_tuple(tuple: RouteRowTuple) -> Result<Route, DomainError> {
    let (
        id_raw,
        proj_id_raw,
        domain_raw,
        host,
        port,
        tls_raw,
        status_raw,
        created_at,
        ws_raw,
        headers_raw,
    ) = tuple;

    let route_id = RouteId::parse(&id_raw)?;
    let project_id = ProjectId::parse(&proj_id_raw)?;
    let domain = DomainName::parse(&domain_raw)?;
    let target = UpstreamTarget::new(&host, port as u16)?;
    let tls_mode = tls_mode_from_str(&tls_raw);
    let status = route_status_from_str(&status_raw);
    let websocket_support = ws_raw != 0;
    let custom_headers: Vec<HeaderRule> = serde_json::from_str(&headers_raw).unwrap_or_default();

    Ok(Route {
        id: route_id,
        project_id,
        domain,
        target,
        tls_mode,
        status,
        created_at_epoch_s: created_at as u64,
        websocket_support,
        custom_headers,
    })
}

impl RouteRepositoryPort for SqliteRouteRepository {
    fn save_route(&self, route: &Route) -> Result<(), DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let headers_json =
            serde_json::to_string(&route.custom_headers).unwrap_or_else(|_| "[]".to_string());
        let ws_int: i64 = if route.websocket_support { 1 } else { 0 };

        conn.execute(
            r#"
            INSERT INTO routes (
                id, project_id, domain, target_host, target_port,
                tls_mode, status, created_at_epoch_s,
                websocket_support, custom_headers
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(id) DO UPDATE SET
                project_id = excluded.project_id,
                domain = excluded.domain,
                target_host = excluded.target_host,
                target_port = excluded.target_port,
                tls_mode = excluded.tls_mode,
                status = excluded.status,
                websocket_support = excluded.websocket_support,
                custom_headers = excluded.custom_headers;
            "#,
            params![
                route.id.to_string(),
                route.project_id.to_string(),
                route.domain.as_str(),
                route.target.host(),
                route.target.port() as i64,
                tls_mode_to_str(route.tls_mode),
                route_status_to_str(route.status),
                route.created_at_epoch_s as i64,
                ws_int,
                headers_json
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
            {
                DomainError::Repository(format!(
                    "Foreign key violation: referenced project '{}' does not exist",
                    route.project_id
                ))
            }
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                DomainError::RouteConflict(format!(
                    "Domain '{}' is already assigned to another route",
                    route.domain
                ))
            }
            other => DomainError::Repository(format!("Failed to save route: {other}")),
        })?;

        Ok(())
    }

    fn get_route(&self, id: &RouteId) -> Result<Option<Route>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, project_id, domain, target_host, target_port,
                       tls_mode, status, created_at_epoch_s,
                       websocket_support, custom_headers
                FROM routes WHERE id = ?1;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

        let tuple_opt = stmt
            .query_row(params![id.to_string()], |row| {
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
                ))
            })
            .optional()
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        match tuple_opt {
            Some(tuple) => Ok(Some(parse_route_tuple(tuple)?)),
            None => Ok(None),
        }
    }

    fn find_by_domain(&self, domain: &DomainName) -> Result<Option<Route>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, project_id, domain, target_host, target_port,
                       tls_mode, status, created_at_epoch_s,
                       websocket_support, custom_headers
                FROM routes WHERE domain = ?1;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

        let tuple_opt = stmt
            .query_row(params![domain.as_str()], |row| {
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
                ))
            })
            .optional()
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        match tuple_opt {
            Some(tuple) => Ok(Some(parse_route_tuple(tuple)?)),
            None => Ok(None),
        }
    }

    fn list_routes_for_project(&self, project_id: &ProjectId) -> Result<Vec<Route>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, project_id, domain, target_host, target_port,
                       tls_mode, status, created_at_epoch_s,
                       websocket_support, custom_headers
                FROM routes WHERE project_id = ?1
                ORDER BY created_at_epoch_s ASC;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

        let rows = stmt
            .query_map(params![project_id.to_string()], |row| {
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
                ))
            })
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        let mut routes = Vec::new();
        for item in rows {
            let tuple =
                item.map_err(|e| DomainError::Repository(format!("Row read error: {e}")))?;
            routes.push(parse_route_tuple(tuple)?);
        }

        Ok(routes)
    }

    fn list_all_routes(&self) -> Result<Vec<Route>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, project_id, domain, target_host, target_port,
                       tls_mode, status, created_at_epoch_s,
                       websocket_support, custom_headers
                FROM routes
                ORDER BY created_at_epoch_s ASC;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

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
                ))
            })
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        let mut routes = Vec::new();
        for item in rows {
            let tuple =
                item.map_err(|e| DomainError::Repository(format!("Row read error: {e}")))?;
            routes.push(parse_route_tuple(tuple)?);
        }

        Ok(routes)
    }

    fn delete_route(&self, id: &RouteId) -> Result<bool, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let rows_affected = conn
            .execute("DELETE FROM routes WHERE id = ?1;", params![id.to_string()])
            .map_err(|e| DomainError::Repository(format!("Failed to delete route: {e}")))?;

        Ok(rows_affected > 0)
    }
}
