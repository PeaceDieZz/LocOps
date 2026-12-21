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

use rusqlite::Connection;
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
        })
    }

    /// Opens an ephemeral in-memory SQLite database and applies all migrations.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = connection::open_in_memory()?;
        run_migrations(&mut conn, None, None)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
        })
    }

    /// Returns a new `SqliteProjectRepository` backed by this storage instance.
    #[must_use]
    pub fn project_repository(&self) -> SqliteProjectRepository {
        SqliteProjectRepository::new(Arc::clone(&self.conn))
    }

    /// Returns a new `SqliteRouteRepository` backed by this storage instance.
    #[must_use]
    pub fn route_repository(&self) -> SqliteRouteRepository {
        SqliteRouteRepository::new(Arc::clone(&self.conn))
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
        SqliteGatewaySnapshotRepository::new(Arc::clone(&self.conn))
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

        let projects_count: usize =
            conn.query_row("SELECT COUNT(*) FROM projects;", [], |r| r.get(0))?;

        let routes_count: usize =
            conn.query_row("SELECT COUNT(*) FROM routes;", [], |r| r.get(0))?;

        let domains_count: usize =
            conn.query_row("SELECT COUNT(*) FROM domains;", [], |r| r.get(0))?;

        let certificates_count: usize =
            conn.query_row("SELECT COUNT(*) FROM certificates;", [], |r| r.get(0))?;

        Ok(StorageStats {
            schema_version,
            projects_count,
            routes_count,
            domains_count,
            certificates_count,
        })
    }
}
