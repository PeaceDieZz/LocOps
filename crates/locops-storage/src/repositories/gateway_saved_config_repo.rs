//! SQLite repository for user-saved named Gateway configurations (Caddyfile / JSON profiles).

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use locops_core::domain::config_history::{
    redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers, redact_preserved_directive,
    redact_route_sensitive_headers,
};
use locops_core::domain::errors::DomainError;
use locops_core::domain::models::{Route, RouteStatus};

fn redact_saved_raw_content(format: &str, raw_content: &str) -> String {
    if format == "json" {
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw_content) {
            let _ = redact_caddy_json_http_headers(&mut val);
            if let Ok(pretty) = serde_json::to_string_pretty(&val) {
                return pretty;
            }
        }
    }
    redact_caddyfile_sensitive_headers(raw_content)
}

const MAX_CONFIG_NAME_LEN: usize = 80;
const MAX_CONFIG_DESC_LEN: usize = 240;

/// Summary metadata for a user-saved named Gateway configuration profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewaySavedConfigSummary {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source_format: String,
    pub config_hash: String,
    pub routes_count: usize,
    pub active_routes_count: usize,
    pub has_preserved_directives: bool,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
}

/// Complete persisted named Gateway configuration profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewaySavedConfigEntry {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source_format: String,
    pub raw_content: String,
    pub routes: Vec<Route>,
    pub preserved_directives: Vec<String>,
    pub config_hash: String,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
}

/// SQLite repository managing named Gateway configuration profiles.
#[derive(Clone)]
pub struct SqliteGatewaySavedConfigRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteGatewaySavedConfigRepository {
    /// Creates a new `SqliteGatewaySavedConfigRepository` backed by the shared SQLite connection.
    #[must_use]
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    fn current_epoch_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn normalize_and_validate_inputs(
        name: &str,
        description: Option<&str>,
        source_format: &str,
        raw_content: &str,
    ) -> Result<(String, Option<String>, String), DomainError> {
        let clean_name = name.trim().to_string();
        if clean_name.is_empty() {
            return Err(DomainError::Validation(
                "Configuration name cannot be empty".to_string(),
            ));
        }
        if clean_name.chars().count() > MAX_CONFIG_NAME_LEN {
            return Err(DomainError::Validation(format!(
                "Configuration name cannot exceed {MAX_CONFIG_NAME_LEN} characters"
            )));
        }

        let clean_desc = description
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.chars().count() > MAX_CONFIG_DESC_LEN {
                    s.chars().take(MAX_CONFIG_DESC_LEN).collect()
                } else {
                    s.to_string()
                }
            });

        let clean_fmt = match source_format.trim().to_ascii_lowercase().as_str() {
            "caddyfile" => "caddyfile".to_string(),
            "json" => "json".to_string(),
            other => {
                return Err(DomainError::Validation(format!(
                    "Unsupported saved configuration format '{other}'; expected 'caddyfile' or 'json'"
                )));
            }
        };

        if raw_content.trim().is_empty() {
            return Err(DomainError::Validation(
                "Saved configuration content cannot be empty".to_string(),
            ));
        }

        Ok((clean_name, clean_desc, clean_fmt))
    }

    /// Lists all named saved Gateway configurations ordered most-recently-updated first.
    pub fn list_configs(&self) -> Result<Vec<GatewaySavedConfigSummary>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, description, source_format, config_hash, routes_json,
                       preserved_directives_json, created_at_epoch_s, updated_at_epoch_s
                FROM gateway_saved_configs
                ORDER BY updated_at_epoch_s DESC, name ASC;
                "#,
            )
            .map_err(|e| {
                DomainError::Repository(format!("Failed preparing saved config query: {e}"))
            })?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| DomainError::Repository(format!("Failed querying saved configs: {e}")))?;

        let mut out = Vec::new();
        for row_res in rows {
            let (
                id,
                name,
                description,
                source_format,
                config_hash,
                routes_json,
                preserved_json,
                created_at,
                updated_at,
            ) = row_res.map_err(|e| {
                DomainError::Repository(format!("Failed reading saved config row: {e}"))
            })?;

            let routes: Vec<Route> = serde_json::from_str(&routes_json).unwrap_or_default();
            let preserved: Vec<String> = serde_json::from_str(&preserved_json).unwrap_or_default();
            let active_routes_count = routes
                .iter()
                .filter(|r| r.status == RouteStatus::Active)
                .count();

            out.push(GatewaySavedConfigSummary {
                id,
                name,
                description,
                source_format,
                config_hash,
                routes_count: routes.len(),
                active_routes_count,
                has_preserved_directives: !preserved.is_empty(),
                created_at_epoch_s: created_at as u64,
                updated_at_epoch_s: updated_at as u64,
            });
        }
        Ok(out)
    }

    /// Retrieves a single named saved configuration by ID.
    pub fn get_config(&self, id: &str) -> Result<Option<GatewaySavedConfigEntry>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        Self::get_config_in_conn(&conn, id)
    }

    /// Creates or updates a named saved configuration profile.
    #[allow(clippy::too_many_arguments)]
    pub fn save_config(
        &self,
        id: Option<&str>,
        name: &str,
        description: Option<&str>,
        source_format: &str,
        raw_content: &str,
        routes: &[Route],
        preserved_directives: &[String],
        config_hash: &str,
    ) -> Result<GatewaySavedConfigEntry, DomainError> {
        let (clean_name, clean_desc, clean_fmt) =
            Self::normalize_and_validate_inputs(name, description, source_format, raw_content)?;

        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let now = Self::current_epoch_s();
        let sanitized_raw = redact_saved_raw_content(&clean_fmt, raw_content);
        let redacted_routes: Vec<Route> =
            routes.iter().map(redact_route_sensitive_headers).collect();
        let redacted_preserved: Vec<String> = preserved_directives
            .iter()
            .map(|d| redact_preserved_directive(d))
            .collect();
        let routes_json = serde_json::to_string(&redacted_routes)
            .map_err(|e| DomainError::Repository(format!("Failed serializing routes: {e}")))?;
        let preserved_json = serde_json::to_string(&redacted_preserved).map_err(|e| {
            DomainError::Repository(format!("Failed serializing preserved directives: {e}"))
        })?;

        let duplicate_id: Option<String> = conn
            .query_row(
                "SELECT id FROM gateway_saved_configs WHERE LOWER(name) = LOWER(?1) LIMIT 1;",
                params![&clean_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                DomainError::Repository(format!("Failed checking config name uniqueness: {e}"))
            })?;

        if let Some(existing_id) = duplicate_id {
            if id.is_none_or(|target_id| target_id != existing_id) {
                return Err(DomainError::Validation(format!(
                    "A saved configuration named '{clean_name}' already exists"
                )));
            }
        }

        if let Some(existing_id) = id {
            let updated = conn
                .execute(
                    r#"
                    UPDATE gateway_saved_configs
                    SET name = ?2,
                        description = ?3,
                        source_format = ?4,
                        raw_content = ?5,
                        routes_json = ?6,
                        preserved_directives_json = ?7,
                        config_hash = ?8,
                        updated_at_epoch_s = ?9
                    WHERE id = ?1;
                    "#,
                    params![
                        existing_id,
                        clean_name,
                        clean_desc,
                        clean_fmt,
                        sanitized_raw,
                        routes_json,
                        preserved_json,
                        config_hash,
                        now as i64
                    ],
                )
                .map_err(|e| {
                    DomainError::Repository(format!("Failed updating saved config: {e}"))
                })?;

            if updated == 0 {
                return Err(DomainError::Repository(format!(
                    "Saved configuration '{existing_id}' not found"
                )));
            }

            return Self::get_config_in_conn(&conn, existing_id)?.ok_or_else(|| {
                DomainError::Repository(format!(
                    "Saved configuration '{existing_id}' missing after update"
                ))
            });
        }

        let new_id = format!("cfg-{}", Uuid::new_v4());
        conn.execute(
            r#"
            INSERT INTO gateway_saved_configs (
                id, name, description, source_format, raw_content, routes_json,
                preserved_directives_json, config_hash, created_at_epoch_s, updated_at_epoch_s
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9);
            "#,
            params![
                new_id,
                clean_name,
                clean_desc,
                clean_fmt,
                sanitized_raw,
                routes_json,
                preserved_json,
                config_hash,
                now as i64
            ],
        )
        .map_err(|e| DomainError::Repository(format!("Failed inserting saved config: {e}")))?;

        Ok(GatewaySavedConfigEntry {
            id: new_id,
            name: clean_name,
            description: clean_desc,
            source_format: clean_fmt,
            raw_content: sanitized_raw,
            routes: redacted_routes,
            preserved_directives: redacted_preserved,
            config_hash: config_hash.to_string(),
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
        })
    }

    /// Deletes a saved configuration profile by ID. Returns `true` if deleted.
    pub fn delete_config(&self, id: &str) -> Result<bool, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let deleted = conn
            .execute(
                "DELETE FROM gateway_saved_configs WHERE id = ?1;",
                params![id],
            )
            .map_err(|e| DomainError::Repository(format!("Failed deleting saved config: {e}")))?;

        Ok(deleted > 0)
    }

    fn get_config_in_conn(
        conn: &Connection,
        id: &str,
    ) -> Result<Option<GatewaySavedConfigEntry>, DomainError> {
        let row_opt = conn
            .query_row(
                r#"
                SELECT id, name, description, source_format, raw_content, routes_json,
                       preserved_directives_json, config_hash, created_at_epoch_s, updated_at_epoch_s
                FROM gateway_saved_configs
                WHERE id = ?1;
                "#,
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| DomainError::Repository(format!("Failed querying saved config: {e}")))?;

        let Some((
            row_id,
            name,
            description,
            source_format,
            raw_content,
            routes_json,
            preserved_json,
            config_hash,
            created_at,
            updated_at,
        )) = row_opt
        else {
            return Ok(None);
        };

        let routes: Vec<Route> = serde_json::from_str(&routes_json).map_err(|e| {
            DomainError::Repository(format!(
                "Corrupt routes_json in saved config '{row_id}': {e}"
            ))
        })?;
        let preserved_directives: Vec<String> =
            serde_json::from_str(&preserved_json).unwrap_or_default();

        Ok(Some(GatewaySavedConfigEntry {
            id: row_id,
            name,
            description,
            source_format,
            raw_content,
            routes,
            preserved_directives,
            config_hash,
            created_at_epoch_s: created_at as u64,
            updated_at_epoch_s: updated_at as u64,
        }))
    }
}
