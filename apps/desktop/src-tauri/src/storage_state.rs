//! Managed SQLite storage coordinator with explicit recovery workflows (no silent `:memory:` fallback).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::Utc;
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use locops_core::ports::SecretStorePort;
use locops_storage::migrations::{restore_from_backup, verify_sqlite_file_integrity};
use locops_storage::{SqliteStorage, StorageError};
use serde::{Deserialize, Serialize};
#[cfg(not(test))]
use tauri::State;

use crate::paths::AppPaths;

#[derive(Clone)]
struct StorageRecoveryState {
    db_path: PathBuf,
    error_message: String,
}

/// Diagnostic snapshot exposed to the frontend to detect startup storage errors
/// and offer user-driven backup restoration or fresh re-initialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageHealthInfo {
    pub ready: bool,
    pub db_path: String,
    pub error_message: Option<String>,
    pub available_backups: Vec<String>,
}

/// Managed storage wrapper holding either an open persistent `SqliteStorage`
/// or an explicit recovery state when startup database initialization failed.
#[derive(Clone)]
pub struct ManagedStorage {
    state: Arc<RwLock<Result<SqliteStorage, StorageRecoveryState>>>,
    secret_store: Option<Arc<dyn SecretStorePort>>,
}

impl ManagedStorage {
    /// Wraps the startup `SqliteStorage::open(...)` result without ever falling back to in-memory storage.
    #[must_use]
    pub fn from_open_result(res: Result<SqliteStorage, StorageError>, db_path: PathBuf) -> Self {
        Self::from_open_result_with_secret_store(res, db_path, None)
    }

    /// Wraps the startup `SqliteStorage::open(...)` result with an attached `SecretStorePort`.
    #[must_use]
    pub fn from_open_result_with_secret_store(
        res: Result<SqliteStorage, StorageError>,
        db_path: PathBuf,
        secret_store: Option<Arc<dyn SecretStorePort>>,
    ) -> Self {
        let inner = match res {
            Ok(storage) => Ok(match secret_store {
                Some(ref store) => storage.with_secret_store(Arc::clone(store)),
                None => storage,
            }),
            Err(err) => Err(StorageRecoveryState {
                db_path,
                error_message: err.to_string(),
            }),
        };
        Self {
            state: Arc::new(RwLock::new(inner)),
            secret_store,
        }
    }

    /// Returns a cloned handle to the persistent `SqliteStorage`, or returns `ErrorCode::DatabaseError`
    /// when storage is currently in recovery mode.
    pub fn require_ready(&self) -> Result<SqliteStorage, AppError> {
        let guard = self
            .state
            .read()
            .map_err(|e| AppError::internal(format!("Storage state lock poisoned: {e}")))?;
        match &*guard {
            Ok(storage) => Ok(storage.clone()),
            Err(recovery) => Err(AppError::new(
                ErrorCode::DatabaseError,
                ErrorCategory::Storage,
                format!(
                    "Persistent database '{}' requires recovery: {}",
                    recovery.db_path.display(),
                    recovery.error_message
                ),
            )),
        }
    }

    /// Evaluates current storage readiness and available pre-migration backups.
    #[must_use]
    pub fn health(&self, paths: &AppPaths) -> StorageHealthInfo {
        let available_backups = Self::list_backup_files(&paths.backups_dir());
        match self.state.read() {
            Ok(guard) => match &*guard {
                Ok(storage) => StorageHealthInfo {
                    ready: true,
                    db_path: storage
                        .database_path()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| paths.database_path().display().to_string()),
                    error_message: None,
                    available_backups,
                },
                Err(recovery) => StorageHealthInfo {
                    ready: false,
                    db_path: recovery.db_path.display().to_string(),
                    error_message: Some(recovery.error_message.clone()),
                    available_backups,
                },
            },
            Err(err) => StorageHealthInfo {
                ready: false,
                db_path: paths.database_path().display().to_string(),
                error_message: Some(format!("Storage lock poisoned: {err}")),
                available_backups,
            },
        }
    }

    /// Restores the most recent integrity-verified `.db` backup snapshot (`pre-migration-v*` or
    /// `pre_restore-*`) and reopens persistent SQLite storage.
    ///
    /// Refuses if storage is currently healthy to prevent accidental live data overwrite.
    pub fn restore_latest_backup(&self, paths: &AppPaths) -> Result<StorageHealthInfo, AppError> {
        let mut guard = self
            .state
            .write()
            .map_err(|e| AppError::internal(format!("Storage state write lock poisoned: {e}")))?;

        if guard.is_ok() {
            return Err(AppError::validation(
                "Persistent database is healthy; backup restore is only allowed in recovery mode",
            ));
        }

        let db_path = paths.database_path();
        let backups = Self::list_backup_paths(&paths.backups_dir());
        if backups.is_empty() {
            let err = AppError::not_found("No pre-migration backup snapshot found to restore");
            *guard = Err(StorageRecoveryState {
                db_path,
                error_message: err.message.clone(),
            });
            return Err(err);
        }

        let mut chosen_backup: Option<PathBuf> = None;
        for candidate in &backups {
            match verify_sqlite_file_integrity(candidate) {
                Ok(_) => {
                    chosen_backup = Some(candidate.clone());
                    break;
                }
                Err(verify_err) => {
                    tracing::warn!(
                        candidate = %candidate.display(),
                        error = %verify_err,
                        "Skipping invalid or incompatible SQLite backup candidate during recovery"
                    );
                }
            }
        }

        let latest = match chosen_backup {
            Some(path) => path,
            None => {
                let err = AppError::database(
                    "All available backup snapshots failed read-only integrity or schema compatibility verification",
                );
                *guard = Err(StorageRecoveryState {
                    db_path,
                    error_message: err.message.clone(),
                });
                return Err(err);
            }
        };

        if let Err(err) = restore_from_backup(&db_path, &latest) {
            let app_err: AppError = err.into();
            *guard = Err(StorageRecoveryState {
                db_path,
                error_message: app_err.message.clone(),
            });
            return Err(app_err);
        }

        let opened = match SqliteStorage::open(&db_path, paths.backups_dir()) {
            Ok(s) => {
                let attached = match self.secret_store {
                    Some(ref store) => s.with_secret_store(Arc::clone(store)),
                    None => s,
                };
                if let Err(mig_err) = attached.migrate_legacy_plaintext_route_headers() {
                    tracing::warn!(
                        "Failed migrating legacy plaintext route headers after restore: {mig_err}"
                    );
                }
                attached
            }
            Err(err) => {
                let app_err: AppError = err.into();
                *guard = Err(StorageRecoveryState {
                    db_path,
                    error_message: app_err.message.clone(),
                });
                return Err(app_err);
            }
        };

        *guard = Ok(opened);
        drop(guard);

        tracing::info!(
            backup = %latest.display(),
            db = %db_path.display(),
            "Restored persistent SQLite database from integrity-verified backup snapshot"
        );
        Ok(self.health(paths))
    }

    /// Archives the corrupt database file into `backups/` (preserving user evidence) and
    /// initializes a clean persistent database. Refuses if storage is currently healthy.
    pub fn reinitialize_fresh(&self, paths: &AppPaths) -> Result<StorageHealthInfo, AppError> {
        let mut guard = self
            .state
            .write()
            .map_err(|e| AppError::internal(format!("Storage state write lock poisoned: {e}")))?;

        if guard.is_ok() {
            return Err(AppError::validation(
                "Persistent database is healthy; fresh reinitialization is only allowed in recovery mode",
            ));
        }

        let db_path = paths.database_path();
        let backup_dir = paths.backups_dir();
        if let Err(e) = fs::create_dir_all(&backup_dir) {
            let err = AppError::io(format!(
                "Failed creating backup directory '{}': {e}",
                backup_dir.display()
            ));
            *guard = Err(StorageRecoveryState {
                db_path,
                error_message: err.message.clone(),
            });
            return Err(err);
        }

        if db_path.exists() {
            let timestamp = Utc::now().format("%Y%m%d%H%M%S%3f");
            let archive_path = backup_dir.join(format!("corrupt-{timestamp}.db"));
            if let Err(e) = fs::rename(&db_path, &archive_path) {
                let err = AppError::io(format!(
                    "Failed archiving corrupt database '{}' to '{}': {e}",
                    db_path.display(),
                    archive_path.display()
                ));
                *guard = Err(StorageRecoveryState {
                    db_path,
                    error_message: err.message.clone(),
                });
                return Err(err);
            }
            tracing::warn!(
                archived_to = %archive_path.display(),
                "Archived corrupt SQLite database before reinitializing fresh database"
            );
        }

        for suffix in ["-wal", "-shm"] {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                let _ = fs::remove_file(&sidecar);
            }
        }

        let opened = match SqliteStorage::open(&db_path, &backup_dir) {
            Ok(s) => match self.secret_store {
                Some(ref store) => s.with_secret_store(Arc::clone(store)),
                None => s,
            },
            Err(err) => {
                let app_err: AppError = err.into();
                *guard = Err(StorageRecoveryState {
                    db_path,
                    error_message: app_err.message.clone(),
                });
                return Err(app_err);
            }
        };

        *guard = Ok(opened);
        drop(guard);

        Ok(self.health(paths))
    }

    fn list_backup_paths(backup_dir: &Path) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(backup_dir) else {
            return Vec::new();
        };

        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        (n.starts_with("pre-migration-")
                            || n.starts_with("pre_restore-")
                            || n.starts_with("pre-restore-")
                            || n.starts_with("pre-update-"))
                            && !n.starts_with("pre-migration-settings-")
                            && n.ends_with(".db")
                    })
            })
            .collect();

        files.sort_by(|a, b| {
            let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
            let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
            mb.cmp(&ma).then_with(|| b.cmp(a))
        });
        files
    }

    fn list_backup_files(backup_dir: &Path) -> Vec<String> {
        Self::list_backup_paths(backup_dir)
            .into_iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[tauri::command]
pub fn storage_get_health(
    storage: State<'_, ManagedStorage>,
    paths: State<'_, AppPaths>,
) -> Result<StorageHealthInfo, AppError> {
    Ok(storage.health(&paths))
}

#[cfg(not(test))]
#[tauri::command]
pub async fn storage_restore_latest_backup(
    storage: State<'_, ManagedStorage>,
    paths: State<'_, AppPaths>,
) -> Result<StorageHealthInfo, AppError> {
    let storage = storage.inner().clone();
    let paths = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || storage.restore_latest_backup(&paths))
        .await
        .map_err(|e| AppError::internal(format!("storage_restore_latest_backup join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn storage_reinitialize_fresh(
    storage: State<'_, ManagedStorage>,
    paths: State<'_, AppPaths>,
) -> Result<StorageHealthInfo, AppError> {
    let storage = storage.inner().clone();
    let paths = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || storage.reinitialize_fresh(&paths))
        .await
        .map_err(|e| AppError::internal(format!("storage_reinitialize_fresh join error: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_paths(dir: &Path) -> AppPaths {
        AppPaths {
            data_dir: dir.join("data"),
            config_dir: dir.join("config"),
            log_dir: dir.join("logs"),
            cache_dir: dir.join("cache"),
            resource_dir: PathBuf::from("/bundle"),
        }
    }

    #[test]
    fn test_managed_storage_recovery_reinitialize_and_restore_backup() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::create_dir_all(paths.backups_dir()).unwrap();

        // 1. Corrupt database enters explicit recovery state (never silent :memory:)
        fs::write(paths.database_path(), b"not-a-valid-sqlite-database").unwrap();
        let res = SqliteStorage::open(paths.database_path(), paths.backups_dir());
        let managed = ManagedStorage::from_open_result(res, paths.database_path());

        let health = managed.health(&paths);
        assert!(!health.ready);
        assert!(health.error_message.is_some());
        match managed.require_ready() {
            Err(err) => assert_eq!(err.code, ErrorCode::DatabaseError),
            Ok(_) => panic!("Expected DatabaseError when storage requires recovery"),
        }

        // 2. Reinitialize fresh archives corrupt file into backups/ and recovers to Ready
        let recovered = managed.reinitialize_fresh(&paths).expect("reinit fresh");
        assert!(recovered.ready);
        assert!(recovered.error_message.is_none());
        assert!(managed.require_ready().is_ok());

        let archived_count = fs::read_dir(paths.backups_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("corrupt-"))
            .count();
        assert_eq!(archived_count, 1);
        drop(managed);

        // 3. Prepare a valid backup snapshot and verify restore_latest_backup recovers too
        let backup_snap = paths.backups_dir().join("pre-migration-v4-test.db");
        {
            let clean_storage = SqliteStorage::open(&backup_snap, paths.backups_dir()).unwrap();
            assert_eq!(
                clean_storage.schema_version().unwrap(),
                locops_storage::CURRENT_SCHEMA_VERSION
            );
        }

        let failed_again = ManagedStorage::from_open_result(
            Err(StorageError::DatabaseOpenError(
                "simulated failure".to_string(),
            )),
            paths.database_path(),
        );
        assert!(!failed_again.health(&paths).ready);
        let restored = failed_again
            .restore_latest_backup(&paths)
            .expect("restore backup");
        assert!(restored.ready);
        assert!(failed_again.require_ready().is_ok());

        // 4. Healthy storage must refuse recovery operations
        assert!(failed_again.restore_latest_backup(&paths).is_err());
        assert!(failed_again.reinitialize_fresh(&paths).is_err());

        // 5. list_backup_paths accepts pre-migration-* and pre_restore-*/pre-restore-* files (rejecting random/symlink/settings files)
        fs::write(paths.backups_dir().join("random.db"), b"other").unwrap();
        fs::write(
            paths
                .backups_dir()
                .join("pre-migration-settings-2026-12-01_00-00-00-000-1.db"),
            b"ignored",
        )
        .unwrap();
        let listed = ManagedStorage::list_backup_files(&paths.backups_dir());
        assert!(!listed.contains(&"random.db".to_string()));
        assert!(!listed
            .iter()
            .any(|n| n.starts_with("pre-migration-settings-")));
        assert!(listed.contains(&"pre-migration-v4-test.db".to_string()));
        assert!(listed.iter().all(|name| {
            (name.starts_with("pre-migration-")
                || name.starts_with("pre_restore-")
                || name.starts_with("pre-restore-"))
                && !name.starts_with("pre-migration-settings-")
                && name.ends_with(".db")
        }));

        #[cfg(unix)]
        {
            let sym_backup = paths.backups_dir().join("pre-migration-v4-symlink.db");
            std::os::unix::fs::symlink(&backup_snap, &sym_backup).unwrap();
            let listed_unix = ManagedStorage::list_backup_files(&paths.backups_dir());
            assert!(!listed_unix.contains(&"pre-migration-v4-symlink.db".to_string()));
        }

        // 5b. Recovery skips corrupt & future-schema newest snapshots and restores valid pre_restore-* snapshot (isolated tempdir)
        drop(failed_again);
        {
            use locops_core::domain::models::Project;
            use locops_core::ports::ProjectRepositoryPort;

            let isolated_dir = tempdir().expect("isolated tempdir");
            let iso_paths = sample_paths(isolated_dir.path());
            fs::create_dir_all(&iso_paths.data_dir).unwrap();
            fs::create_dir_all(iso_paths.backups_dir()).unwrap();
            fs::write(iso_paths.database_path(), b"corrupted-primary-db").unwrap();

            let valid_pre_restore = iso_paths
                .backups_dir()
                .join("pre_restore-20261127000001-valid.db");
            let pre_storage =
                SqliteStorage::open(&valid_pre_restore, iso_paths.backups_dir()).unwrap();
            let saved_proj = Project::new("RecoveredFromPreRestore", None, 100).unwrap();
            pre_storage
                .project_repository()
                .save_project(&saved_proj)
                .unwrap();
            drop(pre_storage);

            // Create a newer corrupt snapshot AND a newer incompatible future-schema snapshot
            std::thread::sleep(std::time::Duration::from_millis(25));
            let newer_corrupt = iso_paths
                .backups_dir()
                .join("pre-migration-v10-20261127999998-bad.db");
            fs::write(&newer_corrupt, b"corrupted-snapshot-bytes").unwrap();

            std::thread::sleep(std::time::Duration::from_millis(25));
            let newer_future = iso_paths
                .backups_dir()
                .join("pre-migration-v99-20261127999999-future.db");
            {
                let conn = locops_storage::connection::open_database(&newer_future).unwrap();
                locops_storage::migrations::set_user_version(
                    &conn,
                    locops_storage::CURRENT_SCHEMA_VERSION + 5,
                )
                .unwrap();
                conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
            }

            let listed_now = ManagedStorage::list_backup_files(&iso_paths.backups_dir());
            assert!(listed_now.contains(&"pre_restore-20261127000001-valid.db".to_string()));

            let degraded = ManagedStorage::from_open_result(
                Err(StorageError::DatabaseOpenError(
                    "corrupt primary db".to_string(),
                )),
                iso_paths.database_path(),
            );
            let recovered_info = degraded.restore_latest_backup(&iso_paths).expect(
                "must skip corrupt and future-schema candidates and restore valid pre_restore",
            );
            assert!(recovered_info.ready);
            let reopened = degraded.require_ready().unwrap();
            assert_eq!(
                reopened.project_repository().list_projects().unwrap()[0].name,
                "RecoveredFromPreRestore"
            );

            // 5c. When all present candidates are corrupt or incompatible, fail closed cleanly
            let bad_only_dir = tempdir().expect("bad only dir");
            let bad_paths = sample_paths(bad_only_dir.path());
            fs::create_dir_all(&bad_paths.data_dir).unwrap();
            fs::create_dir_all(bad_paths.backups_dir()).unwrap();
            fs::write(bad_paths.database_path(), b"corrupt-main").unwrap();
            fs::write(
                bad_paths
                    .backups_dir()
                    .join("pre-migration-v10-20261127000001-bad.db"),
                b"bad-bytes",
            )
            .unwrap();
            let future_only = bad_paths
                .backups_dir()
                .join("pre_restore-20261127000002-future.db");
            {
                let conn = locops_storage::connection::open_database(&future_only).unwrap();
                locops_storage::migrations::set_user_version(
                    &conn,
                    locops_storage::CURRENT_SCHEMA_VERSION + 3,
                )
                .unwrap();
                conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
            }

            let unrecoverable = ManagedStorage::from_open_result(
                Err(StorageError::DatabaseOpenError("disk failure".to_string())),
                bad_paths.database_path(),
            );
            let all_bad_err = unrecoverable
                .restore_latest_backup(&bad_paths)
                .expect_err("all corrupt/incompatible backups must fail recovery");
            assert!(
                all_bad_err
                    .message
                    .contains("All available backup snapshots failed"),
                "unexpected error message: {}",
                all_bad_err.message
            );
        }

        // 6. Failed restore preserves actionable error message (never stuck on "in progress")
        let empty_dir = tempdir().expect("empty dir");
        let empty_paths = sample_paths(empty_dir.path());
        let no_backup_state = ManagedStorage::from_open_result(
            Err(StorageError::DatabaseOpenError("disk failure".to_string())),
            empty_paths.database_path(),
        );
        assert!(no_backup_state.restore_latest_backup(&empty_paths).is_err());
        let health_after_fail = no_backup_state.health(&empty_paths);
        assert!(!health_after_fail.ready);
        assert!(health_after_fail
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("No pre-migration backup snapshot")));
    }
}
