//! SQLite implementation of RouteRepositoryPort.

use rusqlite::{params, Connection, OptionalExtension};
use std::sync::{Arc, Mutex};

use locops_core::application::diagnostics_service::is_sensitive_header_name;
use locops_core::domain::errors::DomainError;
use locops_core::domain::models::{
    DomainName, HeaderDirection, HeaderRule, ProjectId, Route, RouteId, RouteStatus, TlsMode,
    UpstreamTarget,
};
use locops_core::domain::secrets::{SecretRef, SecretValue, SECRET_URI_SCHEME};
use locops_core::ports::{RouteRepositoryPort, SecretStorePort};

pub(crate) const ROUTE_HEADER_SECRET_NAMESPACE: &str = "route_header";

fn encode_header_secret_key(
    route_id: &RouteId,
    direction: HeaderDirection,
    header_name: &str,
) -> String {
    let dir_tag = match direction {
        HeaderDirection::Request => "req",
        HeaderDirection::Response => "resp",
    };
    let lower = header_name.trim().to_ascii_lowercase();
    let mut hex = String::with_capacity(lower.len() * 2);
    for b in lower.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{}_{}_{}", route_id, dir_tag, hex)
}

#[must_use]
pub(crate) fn route_header_secret_ref(
    route_id: &RouteId,
    direction: HeaderDirection,
    header_name: &str,
) -> SecretRef {
    SecretRef::new(
        ROUTE_HEADER_SECRET_NAMESPACE,
        encode_header_secret_key(route_id, direction, header_name),
    )
}

pub(crate) fn externalize_route_headers_for_db(
    route: &Route,
    secret_store: Option<&dyn SecretStorePort>,
) -> Result<Vec<HeaderRule>, DomainError> {
    let Some(store) = secret_store else {
        return Ok(route.custom_headers.clone());
    };
    let mut out = Vec::with_capacity(route.custom_headers.len());
    for h in &route.custom_headers {
        if is_sensitive_header_name(&h.name) {
            if h.value.starts_with(SECRET_URI_SCHEME) || h.value == "[REDACTED]" {
                out.push(h.clone());
            } else {
                let sref = route_header_secret_ref(&route.id, h.direction, &h.name);
                store
                    .set_secret(&sref, &SecretValue::from_str(&h.value))
                    .map_err(|e| {
                        DomainError::Repository(format!(
                            "Failed storing sensitive header '{}' in SecretStore: {}",
                            h.name, e.message
                        ))
                    })?;
                out.push(HeaderRule::new(h.name.clone(), sref.to_uri(), h.direction));
            }
        } else {
            out.push(h.clone());
        }
    }
    Ok(out)
}

pub(crate) fn resolve_route_headers_from_db(
    mut headers: Vec<HeaderRule>,
    secret_store: Option<&dyn SecretStorePort>,
) -> Vec<HeaderRule> {
    let Some(store) = secret_store else {
        return headers;
    };
    for h in &mut headers {
        if h.value.starts_with(SECRET_URI_SCHEME) {
            if let Ok(sref) = SecretRef::from_uri(&h.value) {
                if let Ok(Some(secret)) = store.get_secret(&sref) {
                    if let Ok(plain) = secret.expose_str() {
                        h.value = plain.to_string();
                    }
                }
            }
        }
    }
    headers
}

pub(crate) fn cleanup_removed_route_header_secrets(
    old_headers: &[HeaderRule],
    new_headers: &[HeaderRule],
    secret_store: Option<&dyn SecretStorePort>,
) {
    let Some(store) = secret_store else {
        return;
    };
    for old_h in old_headers {
        if !old_h.value.starts_with(SECRET_URI_SCHEME) {
            continue;
        }
        let still_used = new_headers.iter().any(|nh| nh.value == old_h.value);
        if !still_used {
            if let Ok(sref) = SecretRef::from_uri(&old_h.value) {
                if sref.namespace == ROUTE_HEADER_SECRET_NAMESPACE {
                    let _ = store.delete_secret(&sref);
                }
            }
        }
    }
}

/// SQLite-backed implementation of `RouteRepositoryPort`.
#[derive(Clone)]
pub struct SqliteRouteRepository {
    conn: Arc<Mutex<Connection>>,
    secret_store: Option<Arc<dyn SecretStorePort>>,
}

impl SqliteRouteRepository {
    /// Creates a new `SqliteRouteRepository` backed by a shared SQLite connection.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            secret_store: None,
        }
    }

    /// Creates a new `SqliteRouteRepository` that externalizes sensitive route headers into `secret_store`.
    pub fn with_secret_store(
        conn: Arc<Mutex<Connection>>,
        secret_store: Option<Arc<dyn SecretStorePort>>,
    ) -> Self {
        Self { conn, secret_store }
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

fn parse_route_tuple(
    tuple: RouteRowTuple,
    secret_store: Option<&dyn SecretStorePort>,
) -> Result<Route, DomainError> {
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
    let stored_headers: Vec<HeaderRule> = serde_json::from_str(&headers_raw).unwrap_or_default();
    let custom_headers = resolve_route_headers_from_db(stored_headers, secret_store);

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
        let externalized_headers =
            externalize_route_headers_for_db(route, self.secret_store.as_deref())?;

        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let previous_headers: Vec<HeaderRule> = conn
            .query_row(
                "SELECT custom_headers FROM routes WHERE id = ?1;",
                params![route.id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| {
                DomainError::Repository(format!("Failed reading prior route headers: {e}"))
            })?
            .and_then(|raw| serde_json::from_str::<Vec<HeaderRule>>(&raw).ok())
            .unwrap_or_default();

        let headers_json =
            serde_json::to_string(&externalized_headers).unwrap_or_else(|_| "[]".to_string());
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
                if err.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
            {
                DomainError::Repository(format!(
                    "Foreign key violation: referenced project '{}' does not exist",
                    route.project_id
                ))
            }
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                DomainError::RouteConflict(format!(
                    "Domain '{}' is already assigned to another route",
                    route.domain
                ))
            }
            other => DomainError::Repository(format!("Failed to save route: {other}")),
        })?;
        drop(conn);

        cleanup_removed_route_header_secrets(
            &previous_headers,
            &externalized_headers,
            self.secret_store.as_deref(),
        );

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
            Some(tuple) => Ok(Some(parse_route_tuple(
                tuple,
                self.secret_store.as_deref(),
            )?)),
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
            Some(tuple) => Ok(Some(parse_route_tuple(
                tuple,
                self.secret_store.as_deref(),
            )?)),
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
            routes.push(parse_route_tuple(tuple, self.secret_store.as_deref())?);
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
            routes.push(parse_route_tuple(tuple, self.secret_store.as_deref())?);
        }

        Ok(routes)
    }

    fn delete_route(&self, id: &RouteId) -> Result<bool, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let old_headers: Vec<HeaderRule> = conn
            .query_row(
                "SELECT custom_headers FROM routes WHERE id = ?1;",
                params![id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| DomainError::Repository(format!("Failed reading route headers: {e}")))?
            .and_then(|raw| serde_json::from_str::<Vec<HeaderRule>>(&raw).ok())
            .unwrap_or_default();

        let rows_affected = conn
            .execute("DELETE FROM routes WHERE id = ?1;", params![id.to_string()])
            .map_err(|e| DomainError::Repository(format!("Failed to delete route: {e}")))?;
        drop(conn);

        if rows_affected > 0 {
            cleanup_removed_route_header_secrets(&old_headers, &[], self.secret_store.as_deref());
        }

        Ok(rows_affected > 0)
    }
}
