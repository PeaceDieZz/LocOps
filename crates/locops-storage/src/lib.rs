//! Persistent SQLite storage layer and transactional migration engine for LocOps.
//!
//! Follows ADR-0005 and ADR-0011 specifications:
//! - Implements `ProjectRepositoryPort` and `RouteRepositoryPort` from `locops-core`.
//! - Tunes SQLite PRAGMAs (WAL, foreign keys, busy_timeout).
//! - Runs forward schema migrations using `PRAGMA user_version`.
//! - Automatically creates pre-migration backup snapshots in `backups/`.
//! - Guarantees transactional rollback and snapshot restoration on migration failure.

pub mod backup_tx;
pub mod connection;
pub mod errors;
pub mod migrations;
pub mod repositories;

use locops_core::domain::config_history::{
    redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers, redact_preserved_directive,
    redact_route_sensitive_headers,
};
use locops_core::domain::models::Route;
use locops_core::ports::SecretStorePort;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub use backup_tx::{BackupRestoreTxCounts, BackupRestoreTxSpec};
pub use errors::StorageError;
pub use migrations::{
    get_user_version, prune_automatic_backups, run_migrations, verify_sqlite_file_integrity,
    CURRENT_SCHEMA_VERSION,
};
pub use repositories::{
    GatewayConfigSnapshotEntry, GatewayConfigSnapshotSummary, GatewaySavedConfigEntry,
    GatewaySavedConfigSummary, SqliteCertificateRepository, SqliteDomainRepository,
    SqliteGatewaySavedConfigRepository, SqliteGatewaySnapshotRepository, SqliteProjectRepository,
    SqliteRouteRepository,
};

/// Storage metadata statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStats {
    pub schema_version: usize,
    pub projects_count: usize,
    pub routes_count: usize,
    pub domains_count: usize,
    pub certificates_count: usize,
}

/// Thread-safe SQLite storage coordinator and repository factory.
#[derive(Clone)]
pub struct SqliteStorage {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<String>,
    secret_store: Option<Arc<dyn SecretStorePort>>,
}

impl SqliteStorage {
    /// Opens or creates a file-backed SQLite database at `db_path`,
    /// executes pending schema migrations (taking a pre-migration backup in `backup_dir`),
    /// and returns an initialized `SqliteStorage` instance.
    pub fn open<P: AsRef<Path>, B: AsRef<Path>>(
        db_path: P,
        backup_dir: B,
    ) -> Result<Self, StorageError> {
        let p = db_path.as_ref();
        let b = backup_dir.as_ref();

        let mut conn = connection::open_database(p)?;
        if let Err((err, backup)) =
            migrations::run_migrations_capturing_backup(&mut conn, Some(p), Some(b))
        {
            // Close the SQLite handle BEFORE touching/restoring DB and WAL/SHM sidecar files.
            drop(conn);
            if let Some(backup_path) = backup {
                migrations::restore_from_backup(p, &backup_path)?;
            }
            return Err(err);
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(p.display().to_string()),
            secret_store: None,
        })
    }

    /// Opens an ephemeral in-memory SQLite database and applies all migrations.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = connection::open_in_memory()?;
        run_migrations(&mut conn, None, None)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
            secret_store: None,
        })
    }

    /// Attaches a `SecretStorePort` used to externalize sensitive route headers out of plaintext SQLite.
    #[must_use]
    pub fn with_secret_store(mut self, secret_store: Arc<dyn SecretStorePort>) -> Self {
        self.secret_store = Some(secret_store);
        self
    }

    /// Returns a new `SqliteProjectRepository` backed by this storage instance.
    #[must_use]
    pub fn project_repository(&self) -> SqliteProjectRepository {
        SqliteProjectRepository::new(Arc::clone(&self.conn))
    }

    /// Returns a new `SqliteRouteRepository` backed by this storage instance.
    #[must_use]
    pub fn route_repository(&self) -> SqliteRouteRepository {
        SqliteRouteRepository::with_secret_store(Arc::clone(&self.conn), self.secret_store.clone())
    }

    /// Returns a new `SqliteDomainRepository` backed by this storage instance.
    #[must_use]
    pub fn domain_repository(&self) -> SqliteDomainRepository {
        SqliteDomainRepository::new(Arc::clone(&self.conn))
    }

    /// Returns a new `SqliteCertificateRepository` backed by this storage instance.
    #[must_use]
    pub fn certificate_repository(&self) -> SqliteCertificateRepository {
        SqliteCertificateRepository::new(Arc::clone(&self.conn))
    }

    /// Returns a new `SqliteGatewaySnapshotRepository` backed by this storage instance.
    #[must_use]
    pub fn gateway_snapshot_repository(&self) -> SqliteGatewaySnapshotRepository {
        SqliteGatewaySnapshotRepository::with_secret_store(
            Arc::clone(&self.conn),
            self.secret_store.clone(),
        )
    }

    /// Migrates legacy plaintext sensitive route headers into `SecretStorePort` and scrubs
    /// any pre-existing unredacted sensitive headers in snapshots/saved configurations.
    pub fn migrate_legacy_plaintext_route_headers(&self) -> Result<usize, StorageError> {
        use locops_core::application::diagnostics_service::is_sensitive_header_name;
        use locops_core::domain::models::{HeaderRule, RouteId};
        use locops_core::domain::secrets::{SecretValue, SECRET_URI_SCHEME};

        let Some(ref store) = self.secret_store else {
            return Ok(0);
        };

        let mut migrated = 0usize;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| StorageError::DatabaseOpenError(format!("Database lock poisoned: {e}")))?;
        let tx = conn.transaction()?;

        // 1. Externalize plaintext sensitive headers in `routes.custom_headers`
        let route_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, custom_headers FROM routes;")?;
            let mapped = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        for (id_str, headers_json) in route_rows {
            let Ok(route_id) = RouteId::parse(&id_str) else {
                continue;
            };
            let Ok(mut headers) = serde_json::from_str::<Vec<HeaderRule>>(&headers_json) else {
                continue;
            };
            let mut changed = false;
            for h in &mut headers {
                if is_sensitive_header_name(&h.name)
                    && !h.value.starts_with(SECRET_URI_SCHEME)
                    && h.value != "[REDACTED]"
                {
                    let sref = repositories::route_repo::route_header_secret_ref(
                        &route_id,
                        h.direction,
                        &h.name,
                    );
                    store
                        .set_secret(&sref, &SecretValue::from_str(&h.value))
                        .map_err(|e| StorageError::MigrationError {
                            version: crate::migrations::CURRENT_SCHEMA_VERSION,
                            message: format!(
                                "Failed migrating sensitive route header to SecretStore: {e}"
                            ),
                        })?;
                    h.value = sref.to_uri();
                    changed = true;
                    migrated += 1;
                }
            }
            if changed {
                let updated_json =
                    serde_json::to_string(&headers).unwrap_or_else(|_| "[]".to_string());
                tx.execute(
                    "UPDATE routes SET custom_headers = ?2 WHERE id = ?1;",
                    params![id_str, updated_json],
                )?;
            }
        }

        // 2. Scrub any legacy unredacted headers in `gateway_config_snapshots.routes_json`
        let snap_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, routes_json FROM gateway_config_snapshots;")?;
            let mapped = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        for (id, routes_json) in snap_rows {
            if let Ok(routes) = serde_json::from_str::<Vec<Route>>(&routes_json) {
                let redacted: Vec<Route> =
                    routes.iter().map(redact_route_sensitive_headers).collect();
                if let Ok(new_json) = serde_json::to_string(&redacted) {
                    if new_json != routes_json {
                        tx.execute(
                            "UPDATE gateway_config_snapshots SET routes_json = ?2 WHERE id = ?1;",
                            params![id, new_json],
                        )?;
                    }
                }
            }
        }

        // 3. Scrub any legacy unredacted headers in `gateway_saved_configs`
        let cfg_rows: Vec<(String, String, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, source_format, raw_content, routes_json, preserved_directives_json FROM gateway_saved_configs;",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        for (id, fmt, raw_content, routes_json, preserved_json) in cfg_rows {
            let new_raw = if fmt == "json" {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw_content) {
                    if redact_caddy_json_http_headers(&mut val) {
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw_content.clone())
                    } else {
                        raw_content.clone()
                    }
                } else {
                    redact_caddyfile_sensitive_headers(&raw_content)
                }
            } else {
                redact_caddyfile_sensitive_headers(&raw_content)
            };
            let new_routes_json =
                if let Ok(routes) = serde_json::from_str::<Vec<Route>>(&routes_json) {
                    let redacted: Vec<Route> =
                        routes.iter().map(redact_route_sensitive_headers).collect();
                    serde_json::to_string(&redacted).unwrap_or_else(|_| routes_json.clone())
                } else {
                    routes_json.clone()
                };
            let new_preserved_json =
                if let Ok(dirs) = serde_json::from_str::<Vec<String>>(&preserved_json) {
                    let redacted: Vec<String> =
                        dirs.iter().map(|d| redact_preserved_directive(d)).collect();
                    serde_json::to_string(&redacted).unwrap_or_else(|_| preserved_json.clone())
                } else {
                    preserved_json.clone()
                };
            if new_raw != raw_content
                || new_routes_json != routes_json
                || new_preserved_json != preserved_json
            {
                tx.execute(
                    "UPDATE gateway_saved_configs SET raw_content = ?2, routes_json = ?3, preserved_directives_json = ?4 WHERE id = ?1;",
                    params![id, new_raw, new_routes_json, new_preserved_json],
                )?;
            }
        }

        tx.commit()?;
        Ok(migrated)
    }

    /// Returns a new `SqliteGatewaySavedConfigRepository` backed by this storage instance.
    #[must_use]
    pub fn gateway_saved_config_repository(&self) -> SqliteGatewaySavedConfigRepository {
        SqliteGatewaySavedConfigRepository::new(Arc::clone(&self.conn))
    }

    /// Returns the database file path, if file-backed.
    #[must_use]
    pub fn database_path(&self) -> Option<&str> {
        self.db_path.as_deref()
    }

    /// Creates a WAL-checkpointed named snapshot copy of the file-backed SQLite database in `backup_dir`.
    /// Returns `Ok(None)` when running on an ephemeral `:memory:` database.
    pub fn create_named_backup(
        &self,
        backup_dir: &Path,
        label: &str,
    ) -> Result<Option<PathBuf>, StorageError> {
        let Some(db_path) = self.db_path.as_deref() else {
            return Ok(None);
        };
        let conn = self
            .conn
            .lock()
            .map_err(|e| StorageError::BackupError(format!("Database lock poisoned: {e}")))?;
        let path = migrations::runner::create_named_sqlite_backup(
            &conn,
            Path::new(db_path),
            backup_dir,
            label,
        )?;
        Ok(Some(path))
    }

    /// Returns the current schema version from PRAGMA user_version.
    pub fn schema_version(&self) -> Result<usize, StorageError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| StorageError::DatabaseOpenError(format!("Lock poisoned: {e}")))?;
        get_user_version(&conn)
    }

    /// Queries storage statistics (project count, route count, domain count, schema version).
    pub fn stats(&self) -> Result<StorageStats, StorageError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| StorageError::DatabaseOpenError(format!("Lock poisoned: {e}")))?;

        let schema_version = get_user_version(&conn)?;

        let projects_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM projects;", [], |r| r.get(0))?;

        let routes_count: i64 = conn.query_row("SELECT COUNT(*) FROM routes;", [], |r| r.get(0))?;

        let domains_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM domains;", [], |r| r.get(0))?;

        let certificates_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM certificates;", [], |r| r.get(0))?;

        Ok(StorageStats {
            schema_version,
            projects_count: usize::try_from(projects_count).unwrap_or(0),
            routes_count: usize::try_from(routes_count).unwrap_or(0),
            domains_count: usize::try_from(domains_count).unwrap_or(0),
            certificates_count: usize::try_from(certificates_count).unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::app_error::AppError;
    use locops_core::domain::models::{
        DomainName, HeaderDirection, HeaderRule, Project, RouteStatus, TlsMode, UpstreamTarget,
    };
    use locops_core::domain::secrets::{
        SecretRef, SecretStoreHealth, SecretValue, SECRET_URI_SCHEME,
    };
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
    use std::collections::HashMap;

    #[derive(Default)]
    struct TestSecretStore {
        map: Mutex<HashMap<(String, String), Vec<u8>>>,
    }

    impl SecretStorePort for TestSecretStore {
        fn provider_name(&self) -> &'static str {
            "test-memory"
        }
        fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError> {
            self.map.lock().unwrap().insert(
                (secret_ref.namespace.clone(), secret_ref.key.clone()),
                value.expose_bytes().to_vec(),
            );
            Ok(())
        }
        fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError> {
            Ok(self
                .map
                .lock()
                .unwrap()
                .get(&(secret_ref.namespace.clone(), secret_ref.key.clone()))
                .cloned()
                .map(SecretValue::from_bytes))
        }
        fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError> {
            Ok(self
                .map
                .lock()
                .unwrap()
                .remove(&(secret_ref.namespace.clone(), secret_ref.key.clone()))
                .is_some())
        }
        fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError> {
            Ok(self
                .map
                .lock()
                .unwrap()
                .keys()
                .filter(|(ns, _)| ns == namespace)
                .map(|(ns, k)| SecretRef::new(ns.clone(), k.clone()))
                .collect())
        }
        fn check_health(&self) -> Result<SecretStoreHealth, AppError> {
            Ok(SecretStoreHealth {
                provider_name: "test-memory".to_string(),
                is_available: true,
                is_system_vault: false,
                details: None,
            })
        }
    }

    #[test]
    fn route_headers_externalized_to_secret_store_and_redacted_in_snapshots_and_saved_configs() {
        let store = Arc::new(TestSecretStore::default());
        let storage = SqliteStorage::open_in_memory()
            .unwrap()
            .with_secret_store(store.clone());
        let proj = Project::new("SecTest", None, 100).unwrap();
        storage.project_repository().save_project(&proj).unwrap();

        let mut route = Route::new(
            proj.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::Disabled,
            100,
        )
        .with_options(
            true,
            vec![
                HeaderRule::new(
                    "Authorization",
                    "Bearer ULTRA_SECRET_123",
                    HeaderDirection::Request,
                ),
                HeaderRule::new("X-Public-Env", "prod", HeaderDirection::Request),
            ],
        );
        route.status = RouteStatus::Active;

        let route_repo = storage.route_repository();
        route_repo.save_route(&route).unwrap();

        // Raw DB column must NOT contain plaintext secret, only locops-secret:// URI
        let raw_db_headers: String = storage
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT custom_headers FROM routes WHERE id = ?1;",
                params![route.id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!raw_db_headers.contains("ULTRA_SECRET_123"));
        assert!(raw_db_headers.contains(SECRET_URI_SCHEME));
        assert!(raw_db_headers.contains("prod"));

        // Resolved route from repository restores the plaintext secret seamlessly
        let loaded = route_repo.get_route(&route.id).unwrap().unwrap();
        assert_eq!(loaded.custom_headers[0].value, "Bearer ULTRA_SECRET_123");
        assert_eq!(loaded.custom_headers[1].value, "prod");

        // Snapshots and saved configs must persist [REDACTED] in DB
        storage
            .gateway_snapshot_repository()
            .save_snapshot_with_state(
                "hash1",
                std::slice::from_ref(&loaded),
                "api.localhost {\n    header_up Authorization \"[REDACTED]\"\n}",
                None,
                "manual",
                None,
                None,
                true,
            )
            .unwrap();
        let snap_raw: String = storage
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT routes_json FROM gateway_config_snapshots LIMIT 1;",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!snap_raw.contains("ULTRA_SECRET_123"));
        assert!(snap_raw.contains("[REDACTED]"));

        let saved = storage
            .gateway_saved_config_repository()
            .save_config(
                None,
                "Prof1",
                None,
                "caddyfile",
                "api.localhost {\n    header_up Authorization \"Bearer ULTRA_SECRET_123\"\n}",
                std::slice::from_ref(&loaded),
                &["@site(api.localhost): header * X-Api-Key \"INLINE_KEY\"".to_string()],
                "hash1",
            )
            .unwrap();
        assert!(!saved.raw_content.contains("ULTRA_SECRET_123"));
        assert!(!saved.preserved_directives[0].contains("INLINE_KEY"));

        // Deleting route cleans up its secret from SecretStore
        assert!(route_repo.delete_route(&route.id).unwrap());
        assert!(store.list_secrets("route_header").unwrap().is_empty());

        // Legacy plaintext row + legacy snapshot/saved-config migration
        let legacy_route = Route::new(
            proj.id,
            DomainName::parse("legacy.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 9000).unwrap(),
            TlsMode::Disabled,
            200,
        );
        let legacy_headers_json = serde_json::to_string(&vec![HeaderRule::new(
            "X-Api-Key",
            "LEGACY_PLAIN_KEY",
            HeaderDirection::Request,
        )])
        .unwrap();
        storage
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO routes (id, project_id, domain, target_host, target_port, tls_mode, status, created_at_epoch_s, websocket_support, custom_headers) VALUES (?1, ?2, ?3, '127.0.0.1', 9000, 'disabled', 'inactive', 200, 1, ?4);",
                params![legacy_route.id.to_string(), proj.id.to_string(), "legacy.localhost", legacy_headers_json],
            )
            .unwrap();
        assert_eq!(storage.migrate_legacy_plaintext_route_headers().unwrap(), 1);
        let raw_after: String = storage
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT custom_headers FROM routes WHERE id = ?1;",
                params![legacy_route.id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!raw_after.contains("LEGACY_PLAIN_KEY"));
        assert!(raw_after.contains(SECRET_URI_SCHEME));
        assert_eq!(
            route_repo
                .get_route(&legacy_route.id)
                .unwrap()
                .unwrap()
                .custom_headers[0]
                .value,
            "LEGACY_PLAIN_KEY"
        );
    }
}
