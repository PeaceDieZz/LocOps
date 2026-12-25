//! SQLite repository for versioned Gateway configuration snapshots and rollback recovery.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use locops_core::domain::config_history::{
    redact_route_sensitive_headers, ManagedStateSnapshot, ProjectSnapshotItem,
    RouteFirewallRuleSnapshot,
};
use locops_core::domain::dns::DomainKind;
use locops_core::domain::errors::DomainError;
use locops_core::domain::models::{ProjectId, Route, RouteStatus};
use locops_core::ports::SecretStorePort;

use crate::repositories::route_repo::externalize_route_headers_for_db;

const MAX_RETAINED_SNAPSHOTS: i64 = 50;

/// Summary metadata for a persisted Gateway configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfigSnapshotSummary {
    pub id: String,
    pub timestamp_epoch_s: u64,
    pub config_hash: String,
    pub routes_count: usize,
    pub active_routes_count: usize,
    pub trigger_kind: String,
    #[serde(default)]
    pub label: Option<String>,
    pub note: Option<String>,
    pub is_active: bool,
    #[serde(default)]
    pub has_full_state: bool,
}

/// Complete persisted Gateway configuration snapshot including serialized routes,
/// Caddyfile preview, and optional redacted full `ManagedStateSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfigSnapshotEntry {
    pub id: String,
    pub timestamp_epoch_s: u64,
    pub config_hash: String,
    pub routes: Vec<Route>,
    pub caddyfile_preview: String,
    pub trigger_kind: String,
    #[serde(default)]
    pub label: Option<String>,
    pub note: Option<String>,
    pub is_active: bool,
    #[serde(default)]
    pub state_snapshot: Option<ManagedStateSnapshot>,
}

/// SQLite repository managing persisted Caddy Gateway configuration snapshots.
#[derive(Clone)]
pub struct SqliteGatewaySnapshotRepository {
    conn: Arc<Mutex<Connection>>,
    secret_store: Option<Arc<dyn SecretStorePort>>,
}

impl SqliteGatewaySnapshotRepository {
    /// Creates a new `SqliteGatewaySnapshotRepository` backed by the shared SQLite connection.
    #[must_use]
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            secret_store: None,
        }
    }

    /// Creates a new `SqliteGatewaySnapshotRepository` with an attached `SecretStorePort`
    /// for externalizing sensitive headers during rollback restoration.
    #[must_use]
    pub fn with_secret_store(
        conn: Arc<Mutex<Connection>>,
        secret_store: Option<Arc<dyn SecretStorePort>>,
    ) -> Self {
        Self { conn, secret_store }
    }

    /// Persists a new configuration snapshot including an optional redacted `ManagedStateSnapshot` and label.
    #[allow(clippy::too_many_arguments)]
    pub fn save_snapshot_with_state(
        &self,
        config_hash: &str,
        routes: &[Route],
        caddyfile_preview: &str,
        state_snapshot: Option<&ManagedStateSnapshot>,
        trigger_kind: &str,
        label: Option<&str>,
        note: Option<&str>,
        mark_active: bool,
    ) -> Result<GatewayConfigSnapshotEntry, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting snapshot tx: {e}")))?;

        let entry = Self::insert_snapshot_in_tx(
            &tx,
            config_hash,
            routes,
            caddyfile_preview,
            state_snapshot,
            trigger_kind,
            label,
            note,
            mark_active,
        )?;

        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing snapshot tx: {e}")))?;

        Ok(entry)
    }

    /// Saves a snapshot only when the currently active snapshot is absent or differs in `config_hash`.
    /// Returns the existing active snapshot when nothing changed.
    pub fn record_if_changed(
        &self,
        config_hash: &str,
        routes: &[Route],
        caddyfile_preview: &str,
        trigger_kind: &str,
        note: Option<&str>,
    ) -> Result<GatewayConfigSnapshotEntry, DomainError> {
        self.record_if_changed_with_state(
            config_hash,
            routes,
            caddyfile_preview,
            None,
            trigger_kind,
            None,
            note,
        )
    }

    /// Saves a snapshot with `ManagedStateSnapshot` only when the active snapshot differs.
    #[allow(clippy::too_many_arguments)]
    pub fn record_if_changed_with_state(
        &self,
        config_hash: &str,
        routes: &[Route],
        caddyfile_preview: &str,
        state_snapshot: Option<&ManagedStateSnapshot>,
        trigger_kind: &str,
        label: Option<&str>,
        note: Option<&str>,
    ) -> Result<GatewayConfigSnapshotEntry, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting snapshot tx: {e}")))?;

        if let Some(active) = Self::get_active_snapshot_in_conn(&tx)? {
            if active.config_hash == config_hash
                && active.routes.len() == routes.len()
                && active.state_snapshot.as_ref() == state_snapshot
            {
                tx.commit().map_err(|e| {
                    DomainError::Repository(format!("Failed committing snapshot tx: {e}"))
                })?;
                return Ok(active);
            }
        }

        // Exact-state deduplication across retained history: reactivate matching snapshot instead
        // of inserting duplicate versions when reverting back and forth.
        if state_snapshot.is_none() {
            if let Some(matched) = Self::find_and_reactivate_in_tx(&tx, config_hash, routes.len())?
            {
                tx.commit().map_err(|e| {
                    DomainError::Repository(format!("Failed committing snapshot tx: {e}"))
                })?;
                return Ok(matched);
            }
        }

        let entry = Self::insert_snapshot_in_tx(
            &tx,
            config_hash,
            routes,
            caddyfile_preview,
            state_snapshot,
            trigger_kind,
            label,
            note,
            true,
        )?;

        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing snapshot tx: {e}")))?;

        Ok(entry)
    }

    /// Updates user-editable label and note metadata on an existing snapshot entry.
    pub fn update_snapshot_metadata(
        &self,
        id: &str,
        label: Option<&str>,
        note: Option<&str>,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting metadata tx: {e}")))?;

        let updated_rows = tx
            .execute(
                "UPDATE gateway_config_snapshots SET label = ?2, note = ?3 WHERE id = ?1;",
                params![id, label, note],
            )
            .map_err(|e| {
                DomainError::Repository(format!("Failed updating snapshot metadata '{id}': {e}"))
            })?;
        if updated_rows == 0 {
            return Ok(None);
        }

        let updated = Self::get_snapshot_by_id_in_conn(&tx, id)?;
        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing metadata tx: {e}")))?;
        Ok(updated)
    }

    /// Reactivates an existing snapshot with matching `(config_hash, routes_len)` if present,
    /// without inserting a new version row. Returns `None` if no matching snapshot exists.
    pub fn reactivate_matching_snapshot(
        &self,
        config_hash: &str,
        routes_len: usize,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting snapshot tx: {e}")))?;

        let matched = Self::find_and_reactivate_in_tx(&tx, config_hash, routes_len)?;
        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing snapshot tx: {e}")))?;
        Ok(matched)
    }

    fn find_and_reactivate_in_tx(
        tx: &rusqlite::Transaction<'_>,
        config_hash: &str,
        routes_len: usize,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let mut stmt = tx
            .prepare(
                r#"
                SELECT id, timestamp_epoch_s, config_hash, routes_json, caddyfile_preview, trigger_kind, label, note, is_active, state_json
                FROM gateway_config_snapshots
                WHERE config_hash = ?1
                ORDER BY timestamp_epoch_s DESC, rowid DESC;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed querying snapshot hash: {e}")))?;

        let rows = stmt
            .query_map(params![config_hash], Self::map_entry_row)
            .map_err(|e| DomainError::Repository(format!("Snapshot query failed: {e}")))?;

        let mut matched: Option<GatewayConfigSnapshotEntry> = None;
        for row in rows {
            let raw = row.map_err(|e| DomainError::Repository(e.to_string()))?;
            let entry = Self::decode_entry_row(raw)?;
            if entry.routes.len() == routes_len {
                matched = Some(entry);
                break;
            }
        }
        drop(stmt);

        if let Some(mut entry) = matched {
            if !entry.is_active {
                tx.execute("UPDATE gateway_config_snapshots SET is_active = 0;", [])
                    .map_err(|e| {
                        DomainError::Repository(format!("Failed resetting active flag: {e}"))
                    })?;
                tx.execute(
                    "UPDATE gateway_config_snapshots SET is_active = 1 WHERE id = ?1;",
                    params![entry.id],
                )
                .map_err(|e| {
                    DomainError::Repository(format!("Failed reactivating snapshot: {e}"))
                })?;
                entry.is_active = true;
            }
            return Ok(Some(entry));
        }
        Ok(None)
    }

    /// Lists configuration snapshot summaries in reverse chronological order (`newest` first).
    pub fn list_snapshots(
        &self,
        limit: usize,
    ) -> Result<Vec<GatewayConfigSnapshotSummary>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let effective_limit = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, timestamp_epoch_s, config_hash, routes_json, trigger_kind, label, note, is_active, (state_json IS NOT NULL) AS has_full_state
                FROM gateway_config_snapshots
                ORDER BY timestamp_epoch_s DESC, rowid DESC
                LIMIT ?1;
                "#,
            )
            .map_err(|e| DomainError::Repository(format!("Failed preparing snapshot list: {e}")))?;

        let rows = stmt
            .query_map(params![effective_limit], |row| {
                let id: String = row.get(0)?;
                let timestamp_epoch_s: i64 = row.get(1)?;
                let config_hash: String = row.get(2)?;
                let routes_json: String = row.get(3)?;
                let trigger_kind: String = row.get(4)?;
                let label: Option<String> = row.get(5)?;
                let note: Option<String> = row.get(6)?;
                let is_active: i64 = row.get(7)?;
                let has_full_state: i64 = row.get(8)?;
                Ok((
                    id,
                    timestamp_epoch_s,
                    config_hash,
                    routes_json,
                    trigger_kind,
                    label,
                    note,
                    is_active,
                    has_full_state,
                ))
            })
            .map_err(|e| DomainError::Repository(format!("Failed querying snapshot list: {e}")))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                ts,
                config_hash,
                routes_json,
                trigger_kind,
                label,
                note,
                is_active,
                has_full_state,
            ) = row.map_err(|e| DomainError::Repository(format!("Snapshot row error: {e}")))?;
            let routes: Vec<Route> = serde_json::from_str(&routes_json).unwrap_or_default();
            let active_routes_count = routes
                .iter()
                .filter(|r| r.status == RouteStatus::Active)
                .count();
            out.push(GatewayConfigSnapshotSummary {
                id,
                timestamp_epoch_s: ts as u64,
                config_hash,
                routes_count: routes.len(),
                active_routes_count,
                trigger_kind,
                label,
                note,
                is_active: is_active != 0,
                has_full_state: has_full_state != 0,
            });
        }
        Ok(out)
    }

    /// Retrieves a single snapshot entry by ID.
    pub fn get_snapshot(
        &self,
        id: &str,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        Self::get_snapshot_by_id_in_conn(&conn, id)
    }

    /// Retrieves the currently marked active snapshot, if any.
    pub fn get_active_snapshot(&self) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        Self::get_active_snapshot_in_conn(&conn)
    }

    /// Marks the given snapshot ID as the sole active snapshot.
    pub fn set_active_snapshot(
        &self,
        id: &str,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting active tx: {e}")))?;

        let existing = Self::get_snapshot_by_id_in_conn(&tx, id)?;
        if existing.is_none() {
            return Ok(None);
        }

        tx.execute("UPDATE gateway_config_snapshots SET is_active = 0;", [])
            .map_err(|e| DomainError::Repository(format!("Failed clearing active flag: {e}")))?;
        tx.execute(
            "UPDATE gateway_config_snapshots SET is_active = 1 WHERE id = ?1;",
            params![id],
        )
        .map_err(|e| DomainError::Repository(format!("Failed setting active flag: {e}")))?;

        let updated = Self::get_snapshot_by_id_in_conn(&tx, id)?;
        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing active tx: {e}")))?;
        Ok(updated)
    }

    /// Deletes a non-active historical snapshot by ID. Refuses to delete the active snapshot.
    pub fn delete_snapshot(&self, id: &str) -> Result<bool, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let active_flag: Option<i64> = conn
            .query_row(
                "SELECT is_active FROM gateway_config_snapshots WHERE id = ?1;",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                DomainError::Repository(format!("Failed inspecting snapshot '{id}': {e}"))
            })?;

        match active_flag {
            None => Ok(false),
            Some(flag) if flag != 0 => Err(DomainError::Validation(
                "Cannot delete the currently active Gateway configuration snapshot".to_string(),
            )),
            Some(_) => {
                let deleted = conn
                    .execute(
                        "DELETE FROM gateway_config_snapshots WHERE id = ?1 AND is_active = 0;",
                        params![id],
                    )
                    .map_err(|e| {
                        DomainError::Repository(format!("Failed deleting snapshot '{id}': {e}"))
                    })?;
                Ok(deleted > 0)
            }
        }
    }

    /// Atomically replaces all SQLite routes & route domain bindings to match a restored snapshot.
    /// If any route references a deleted project present in `snapshot_projects`, restores that project.
    pub fn replace_state_for_rollback(
        &self,
        routes: &[Route],
        snapshot_projects: &[ProjectSnapshotItem],
    ) -> Result<(usize, usize), DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting rollback tx: {e}")))?;

        let mut existing_project_ids: HashSet<String> = {
            let mut stmt = tx
                .prepare("SELECT id FROM projects ORDER BY created_at_epoch_s ASC;")
                .map_err(|e| DomainError::Repository(format!("Failed querying projects: {e}")))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| DomainError::Repository(format!("Failed reading projects: {e}")))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| DomainError::Repository(format!("Project row error: {e}")))?
                .into_iter()
                .collect()
        };

        let snapshot_projects_by_id: HashMap<&str, &ProjectSnapshotItem> = snapshot_projects
            .iter()
            .map(|p| (p.id.as_str(), p))
            .collect();
        let mut restored_projects_count = 0usize;

        let mut fallback_project_id: Option<String> = tx
            .query_row(
                "SELECT id FROM projects ORDER BY created_at_epoch_s ASC LIMIT 1;",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| {
                DomainError::Repository(format!("Failed querying fallback project: {e}"))
            })?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        tx.execute("DELETE FROM routes;", [])
            .map_err(|e| DomainError::Repository(format!("Failed clearing routes: {e}")))?;

        for route in routes {
            let pid_str = route.project_id.to_string();
            let resolved_project_id = if existing_project_ids.contains(&pid_str) {
                pid_str
            } else if let Some(snap_proj) = snapshot_projects_by_id.get(pid_str.as_str()) {
                tx.execute(
                    r#"
                    INSERT INTO projects (
                        id, name, root_path, icon, icon_color, sort_order, created_at_epoch_s
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);
                    "#,
                    params![
                        snap_proj.id,
                        snap_proj.name,
                        snap_proj.root_path,
                        snap_proj.icon,
                        snap_proj.icon_color,
                        snap_proj.sort_order,
                        now
                    ],
                )
                .map_err(|e| {
                    DomainError::Repository(format!("Failed restoring deleted project: {e}"))
                })?;
                existing_project_ids.insert(pid_str.clone());
                if fallback_project_id.is_none() {
                    fallback_project_id = Some(pid_str.clone());
                }
                restored_projects_count += 1;
                pid_str
            } else if let Some(ref existing_fb) = fallback_project_id {
                existing_fb.clone()
            } else {
                let fb_id = ProjectId::new().to_string();
                tx.execute(
                    "INSERT INTO projects (id, name, root_path, icon, created_at_epoch_s) VALUES (?1, ?2, NULL, 'folder', ?3);",
                    params![fb_id, "Restored Routes", now],
                )
                .map_err(|e| {
                    DomainError::Repository(format!("Failed creating fallback project: {e}"))
                })?;
                existing_project_ids.insert(fb_id.clone());
                fallback_project_id = Some(fb_id.clone());
                restored_projects_count += 1;
                fb_id
            };

            let tls_str = match route.tls_mode {
                locops_core::domain::models::TlsMode::Auto => "auto",
                locops_core::domain::models::TlsMode::InternalCa => "internal_ca",
                locops_core::domain::models::TlsMode::CustomCert => "custom_cert",
                locops_core::domain::models::TlsMode::Disabled => "disabled",
            };
            let status_str = match route.status {
                RouteStatus::Active => "active",
                RouteStatus::Inactive => "inactive",
                RouteStatus::Degraded => "degraded",
                RouteStatus::Error => "error",
            };
            let externalized_headers =
                externalize_route_headers_for_db(route, self.secret_store.as_deref())?;
            let headers_json =
                serde_json::to_string(&externalized_headers).unwrap_or_else(|_| "[]".to_string());
            let ws_int: i64 = if route.websocket_support { 1 } else { 0 };

            tx.execute(
                r#"
                INSERT INTO routes (
                    id, project_id, domain, target_host, target_port,
                    tls_mode, status, created_at_epoch_s,
                    websocket_support, custom_headers
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
                "#,
                params![
                    route.id.to_string(),
                    resolved_project_id,
                    route.domain.as_str(),
                    route.target.host(),
                    route.target.port() as i64,
                    tls_str,
                    status_str,
                    route.created_at_epoch_s as i64,
                    ws_int,
                    headers_json
                ],
            )
            .map_err(|e| DomainError::Repository(format!("Failed restoring route: {e}")))?;

            // Rebind domain registry entry if present or ensure domain exists
            let kind_str = match DomainKind::classify(&route.domain) {
                DomainKind::Localhost => "localhost",
                DomainKind::LocalTld => "local_tld",
                DomainKind::PublicFqdn => "public_fqdn",
            };
            tx.execute(
                r#"
                INSERT INTO domains (domain, kind, expected_ip, assigned_route_id, assigned_project_id, notes, created_at_epoch_s, last_diagnostic_json)
                VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, NULL)
                ON CONFLICT(domain) DO UPDATE SET
                    assigned_route_id = excluded.assigned_route_id,
                    assigned_project_id = excluded.assigned_project_id;
                "#,
                params![
                    route.domain.as_str(),
                    kind_str,
                    route.id.to_string(),
                    resolved_project_id,
                    Some("Restored from gateway snapshot".to_string()),
                    now
                ],
            )
            .map_err(|e| DomainError::Repository(format!("Failed syncing domain entry: {e}")))?;
        }

        // Prune auto-registered domain entries that became unbound after rollback
        tx.execute(
            "DELETE FROM domains WHERE assigned_route_id IS NULL AND notes IN ('Auto-registered via route', 'Restored from gateway snapshot', 'Imported from Caddy config');",
            [],
        )
        .map_err(|e| DomainError::Repository(format!("Failed pruning orphan domains: {e}")))?;

        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing rollback tx: {e}")))?;

        Ok((routes.len(), restored_projects_count))
    }

    /// Backwards-compatible wrapper replacing routes without restoring snapshot projects.
    pub fn replace_routes_for_rollback(&self, routes: &[Route]) -> Result<usize, DomainError> {
        self.replace_state_for_rollback(routes, &[])
            .map(|(routes_count, _)| routes_count)
    }

    /// Updates `route_firewall_rules` on the currently active snapshot without minting a duplicate version.
    pub fn update_active_snapshot_firewall_rules(
        &self,
        rules: &[RouteFirewallRuleSnapshot],
    ) -> Result<bool, DomainError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let Some(active) = Self::get_active_snapshot_in_conn(&conn)? else {
            return Ok(false);
        };
        let Some(state_snapshot) = active.state_snapshot else {
            return Ok(false);
        };

        let updated_state = state_snapshot.with_firewall_rules(rules.to_vec());
        let state_json = serde_json::to_string(&updated_state)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        let tx = conn
            .transaction()
            .map_err(|e| DomainError::Repository(format!("Failed starting fw sync tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE gateway_config_snapshots SET state_json = ?1 WHERE id = ?2;",
                params![state_json, active.id],
            )
            .map_err(|e| {
                DomainError::Repository(format!("Failed updating snapshot firewall rules: {e}"))
            })?;
        tx.commit()
            .map_err(|e| DomainError::Repository(format!("Failed committing fw sync tx: {e}")))?;

        Ok(changed > 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_snapshot_in_tx(
        tx: &rusqlite::Transaction<'_>,
        config_hash: &str,
        routes: &[Route],
        caddyfile_preview: &str,
        state_snapshot: Option<&ManagedStateSnapshot>,
        trigger_kind: &str,
        label: Option<&str>,
        note: Option<&str>,
        mark_active: bool,
    ) -> Result<GatewayConfigSnapshotEntry, DomainError> {
        if mark_active {
            tx.execute("UPDATE gateway_config_snapshots SET is_active = 0;", [])
                .map_err(|e| DomainError::Repository(format!("Failed resetting active: {e}")))?;
        }

        let id = format!("snap-{}", Uuid::new_v4());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let redacted_routes: Vec<Route> =
            routes.iter().map(redact_route_sensitive_headers).collect();
        let routes_json = serde_json::to_string(&redacted_routes)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let state_json: Option<String> = state_snapshot
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        tx.execute(
            r#"
            INSERT INTO gateway_config_snapshots (
                id, timestamp_epoch_s, config_hash, routes_json,
                caddyfile_preview, trigger_kind, label, note, is_active, state_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
            "#,
            params![
                id,
                now as i64,
                config_hash,
                routes_json,
                caddyfile_preview,
                trigger_kind,
                label,
                note,
                if mark_active { 1i64 } else { 0i64 },
                state_json
            ],
        )
        .map_err(|e| DomainError::Repository(format!("Failed inserting snapshot: {e}")))?;

        // Retain active + latest MAX_RETAINED_SNAPSHOTS
        tx.execute(
            r#"
            DELETE FROM gateway_config_snapshots
            WHERE is_active = 0
              AND id NOT IN (
                  SELECT id FROM gateway_config_snapshots
                  ORDER BY timestamp_epoch_s DESC, rowid DESC
                  LIMIT ?1
              );
            "#,
            params![MAX_RETAINED_SNAPSHOTS],
        )
        .map_err(|e| DomainError::Repository(format!("Failed pruning old snapshots: {e}")))?;

        Ok(GatewayConfigSnapshotEntry {
            id,
            timestamp_epoch_s: now,
            config_hash: config_hash.to_string(),
            routes: redacted_routes,
            caddyfile_preview: caddyfile_preview.to_string(),
            trigger_kind: trigger_kind.to_string(),
            label: label.map(str::to_string),
            note: note.map(str::to_string),
            is_active: mark_active,
            state_snapshot: state_snapshot.cloned(),
        })
    }

    fn get_snapshot_by_id_in_conn(
        conn: &Connection,
        id: &str,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let row_opt = conn
            .query_row(
                r#"
                SELECT id, timestamp_epoch_s, config_hash, routes_json,
                       caddyfile_preview, trigger_kind, label, note, is_active, state_json
                FROM gateway_config_snapshots
                WHERE id = ?1;
                "#,
                params![id],
                Self::map_entry_row,
            )
            .optional()
            .map_err(|e| DomainError::Repository(format!("Failed querying snapshot: {e}")))?;

        row_opt.map(Self::decode_entry_row).transpose()
    }

    fn get_active_snapshot_in_conn(
        conn: &Connection,
    ) -> Result<Option<GatewayConfigSnapshotEntry>, DomainError> {
        let row_opt = conn
            .query_row(
                r#"
                SELECT id, timestamp_epoch_s, config_hash, routes_json,
                       caddyfile_preview, trigger_kind, label, note, is_active, state_json
                FROM gateway_config_snapshots
                WHERE is_active = 1
                ORDER BY timestamp_epoch_s DESC, rowid DESC
                LIMIT 1;
                "#,
                [],
                Self::map_entry_row,
            )
            .optional()
            .map_err(|e| {
                DomainError::Repository(format!("Failed querying active snapshot: {e}"))
            })?;

        row_opt.map(Self::decode_entry_row).transpose()
    }

    fn map_entry_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRawRow> {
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
    }

    fn decode_entry_row(row: SnapshotRawRow) -> Result<GatewayConfigSnapshotEntry, DomainError> {
        let (
            id,
            timestamp_epoch_s,
            config_hash,
            routes_json,
            caddyfile_preview,
            trigger_kind,
            label,
            note,
            is_active,
            state_json,
        ) = row;
        let routes: Vec<Route> = serde_json::from_str(&routes_json).map_err(|e| {
            DomainError::Repository(format!("Corrupt routes_json in snapshot '{id}': {e}"))
        })?;
        let state_snapshot: Option<ManagedStateSnapshot> = state_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|raw| {
                serde_json::from_str(raw).map_err(|e| {
                    DomainError::Repository(format!("Corrupt state_json in snapshot '{id}': {e}"))
                })
            })
            .transpose()?;
        Ok(GatewayConfigSnapshotEntry {
            id,
            timestamp_epoch_s: timestamp_epoch_s as u64,
            config_hash,
            routes,
            caddyfile_preview,
            trigger_kind,
            label,
            note,
            is_active: is_active != 0,
            state_snapshot,
        })
    }
}

type SnapshotRawRow = (
    String,
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
);
