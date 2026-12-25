//! Schema migration engine using PRAGMA user_version and pre-migration backup snapshots.

use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::path::{Path, PathBuf};

use crate::errors::StorageError;

/// Individual schema migration descriptor.
pub struct Migration {
    pub version: usize,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: include_str!("v001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "domain_registry",
        sql: include_str!("v002_domain_registry.sql"),
    },
    Migration {
        version: 3,
        name: "route_headers_and_websocket",
        sql: include_str!("v003_route_headers_and_websocket.sql"),
    },
    Migration {
        version: 4,
        name: "certificates",
        sql: include_str!("v004_certificates.sql"),
    },
    Migration {
        version: 5,
        name: "project_icon",
        sql: include_str!("v005_project_icon.sql"),
    },
    Migration {
        version: 6,
        name: "gateway_config_snapshots",
        sql: include_str!("v006_gateway_config_snapshots.sql"),
    },
    Migration {
        version: 7,
        name: "project_icon_color",
        sql: include_str!("v007_project_icon_color.sql"),
    },
    Migration {
        version: 8,
        name: "gateway_saved_configs",
        sql: include_str!("v008_gateway_saved_configs.sql"),
    },
    Migration {
        version: 9,
        name: "project_sort_order",
        sql: include_str!("v009_project_sort_order.sql"),
    },
    Migration {
        version: 10,
        name: "config_history_state",
        sql: include_str!("v010_config_history_state.sql"),
    },
    Migration {
        version: 11,
        name: "snapshot_timestamp_identity",
        sql: include_str!("v011_snapshot_timestamp_identity.sql"),
    },
];

pub const CURRENT_SCHEMA_VERSION: usize = 11;

/// Retrieves the current schema version from SQLite PRAGMA user_version.
pub fn get_user_version(conn: &Connection) -> Result<usize, StorageError> {
    let mut stmt = conn.prepare("PRAGMA user_version;")?;
    let version: i64 = stmt.query_row([], |row| row.get(0))?;
    Ok(usize::try_from(version).unwrap_or(0))
}

/// Sets the SQLite schema version in PRAGMA user_version.
pub fn set_user_version(conn: &Connection, version: usize) -> Result<(), StorageError> {
    conn.execute(&format!("PRAGMA user_version = {version};"), [])?;
    Ok(())
}

/// Atomically copies `src` to `dst` using a unique temporary file in `dst`'s parent directory + `sync_all` + `rename`.
fn atomic_copy_file(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let src_meta = fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Source database path must be a regular non-symlink file",
        ));
    }

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let stem = dst.file_name().and_then(|n| n.to_str()).unwrap_or("sqlite");
    let tmp_path = parent.join(format!(".{stem}.{}.tmp", uuid::Uuid::new_v4().simple()));

    let mut src_file = fs::File::open(src)?;
    let mut dst_opts = fs::OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        dst_opts.mode(0o600);
    }
    let mut dst_file = dst_opts.open(&tmp_path)?;

    if let Err(e) = std::io::copy(&mut src_file, &mut dst_file).and_then(|_| dst_file.sync_all()) {
        drop(dst_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(dst_file);

    if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Creates an atomic snapshot copy of the database prior to applying schema migrations (ADR-0011).
pub fn create_pre_migration_backup(
    db_path: &Path,
    backup_dir: &Path,
    _current_version: usize,
) -> Result<PathBuf, StorageError> {
    create_named_sqlite_backup_file(db_path, backup_dir, "pre-migration")
}

/// Flushes SQLite WAL state and creates a named atomic `.db` snapshot copy inside `backup_dir`.
pub fn create_named_sqlite_backup(
    conn: &Connection,
    db_path: &Path,
    backup_dir: &Path,
    label: &str,
) -> Result<PathBuf, StorageError> {
    let checkpoint_res: Result<(i64, i64, i64), rusqlite::Error> =
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        });
    if let Ok((busy, _, _)) = checkpoint_res {
        if busy != 0 {
            return Err(StorageError::BackupError(
                "SQLite WAL checkpoint reported busy readers; aborting backup snapshot to prevent incomplete copy".to_string(),
            ));
        }
    }
    create_named_sqlite_backup_file(db_path, backup_dir, label)
}

fn create_named_sqlite_backup_file(
    db_path: &Path,
    backup_dir: &Path,
    label: &str,
) -> Result<PathBuf, StorageError> {
    fs::create_dir_all(backup_dir).map_err(|e| {
        StorageError::BackupError(format!(
            "Failed to create backup directory '{}': {}",
            backup_dir.display(),
            e
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700));
    }

    let safe_label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let prefix = if safe_label.trim_matches('-').is_empty() {
        "backup"
    } else {
        safe_label.trim_matches('-')
    };

    let timestamp = chrono::Utc::now().format("%Y-%m-%d_%H-%M-%S-%3f");
    let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let backup_filename = format!("{prefix}-{timestamp}-{short_id}.db");
    let backup_path = backup_dir.join(backup_filename);

    atomic_copy_file(db_path, &backup_path).map_err(|e| {
        StorageError::BackupError(format!(
            "Failed to copy database from '{}' to '{}': {}",
            db_path.display(),
            backup_path.display(),
            e
        ))
    })?;

    Ok(backup_path)
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Atomically restores the database file from a pre-migration snapshot after removing
/// stale `-wal` / `-shm` sidecars so old WAL frames cannot corrupt the restored snapshot.
pub fn restore_from_backup(db_path: &Path, backup_path: &Path) -> Result<(), StorageError> {
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(db_path, suffix);
        if sidecar.exists() {
            fs::remove_file(&sidecar).map_err(|e| {
                StorageError::RollbackError(format!(
                    "Failed removing stale sidecar '{}' prior to restore: {e}",
                    sidecar.display()
                ))
            })?;
        }
    }

    atomic_copy_file(backup_path, db_path).map_err(|e| {
        StorageError::RollbackError(format!(
            "Failed to restore database from backup snapshot '{}' to '{}': {}",
            backup_path.display(),
            db_path.display(),
            e
        ))
    })?;
    Ok(())
}

/// Executes pending forward schema migrations and returns the backup snapshot path on failure so
/// callers (`SqliteStorage::open`) can drop the SQLite `Connection` before calling `restore_from_backup`.
pub fn run_migrations_capturing_backup(
    conn: &mut Connection,
    db_path: Option<&Path>,
    backup_dir: Option<&Path>,
) -> Result<usize, (StorageError, Option<PathBuf>)> {
    let current_version = get_user_version(conn).map_err(|e| (e, None))?;

    if current_version > CURRENT_SCHEMA_VERSION {
        return Err((
            StorageError::IncompatibleSchemaVersion {
                found: current_version,
                supported: CURRENT_SCHEMA_VERSION,
            },
            None,
        ));
    }

    let pending: Vec<&Migration> = MIGRATIONS
        .iter()
        .filter(|m| m.version > current_version)
        .collect();

    if pending.is_empty() {
        return Ok(current_version);
    }

    // Flush any active WAL frames into the main DB file before creating a snapshot copy
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    // Take pre-migration backup for existing non-empty file databases
    let backup_snapshot = match (db_path, backup_dir) {
        (Some(db), Some(backup))
            if db.exists() && fs::metadata(db).map(|m| m.len() > 0).unwrap_or(false) =>
        {
            match create_pre_migration_backup(db, backup, current_version) {
                Ok(p) => Some(p),
                Err(e) => return Err((e, None)),
            }
        }
        _ => None,
    };

    for migration in pending {
        let migration_res = (|| -> Result<(), StorageError> {
            let tx = conn.transaction()?;
            tx.execute_batch(migration.sql)
                .map_err(|e| StorageError::MigrationError {
                    version: migration.version,
                    message: format!("Failed executing migration '{}': {}", migration.name, e),
                })?;
            tx.execute(&format!("PRAGMA user_version = {};", migration.version), [])?;
            tx.commit()?;
            Ok(())
        })();

        if let Err(err) = migration_res {
            return Err((err, backup_snapshot));
        }
    }

    get_user_version(conn).map_err(|e| (e, backup_snapshot))
}

/// Executes all pending forward schema migrations in order inside atomic transactions.
///
/// Rejects databases created by newer versions (`current_version > CURRENT_SCHEMA_VERSION`).
/// If `db_path` and `backup_dir` are provided and `current_version > 0`, flushes WAL state and
/// takes an atomic pre-migration snapshot before executing migrations.
pub fn run_migrations(
    conn: &mut Connection,
    db_path: Option<&Path>,
    backup_dir: Option<&Path>,
) -> Result<usize, StorageError> {
    run_migrations_capturing_backup(conn, db_path, backup_dir).map_err(|(err, _)| err)
}

fn sqlite_immutable_file_uri(path: &Path) -> Result<String, StorageError> {
    use std::fmt::Write as _;

    let raw = path.to_str().ok_or_else(|| {
        StorageError::DatabaseOpenError(format!(
            "Snapshot path '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let slash_path = stripped.replace('\\', "/");

    let mut encoded = String::with_capacity(slash_path.len() * 2);
    for &b in slash_path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(b as char);
            }
            _ => {
                let _ = write!(encoded, "%{b:02X}");
            }
        }
    }

    let uri = if slash_path.starts_with('/') {
        format!("file://{encoded}?immutable=1")
    } else if slash_path.len() >= 2
        && slash_path.as_bytes()[0].is_ascii_alphabetic()
        && slash_path.as_bytes()[1] == b':'
    {
        format!("file:///{encoded}?immutable=1")
    } else {
        format!("file:{encoded}?immutable=1")
    };
    Ok(uri)
}

/// Performs read-only verification of a SQLite snapshot file without creating `-wal` / `-shm`
/// sidecars: checks non-symlink regular file status, non-empty size, schema compatibility
/// (`user_version <= CURRENT_SCHEMA_VERSION`), and `PRAGMA quick_check == "ok"`.
pub fn verify_sqlite_file_integrity(path: &Path) -> Result<usize, StorageError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        StorageError::DatabaseOpenError(format!(
            "Failed inspecting SQLite snapshot '{}': {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(StorageError::DatabaseOpenError(format!(
            "Snapshot '{}' is not a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(StorageError::DatabaseOpenError(format!(
            "Snapshot '{}' is empty",
            path.display()
        )));
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(path, suffix);
        if fs::symlink_metadata(&sidecar).is_ok() {
            return Err(StorageError::DatabaseOpenError(format!(
                "Snapshot '{}' has un-checkpointed '{}' sidecar",
                path.display(),
                suffix
            )));
        }
    }

    let uri = sqlite_immutable_file_uri(path)?;
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| {
        StorageError::DatabaseOpenError(format!(
            "Failed opening snapshot '{}' read-only: {e}",
            path.display()
        ))
    })?;

    let version = get_user_version(&conn)?;
    if version > CURRENT_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchemaVersion {
            found: version,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let check_result: String = conn
        .query_row("PRAGMA quick_check(1);", [], |r| r.get(0))
        .map_err(|e| {
            StorageError::DatabaseOpenError(format!(
                "SQLite quick_check failed for '{}': {e}",
                path.display()
            ))
        })?;
    if !check_result.eq_ignore_ascii_case("ok") {
        return Err(StorageError::DatabaseOpenError(format!(
            "SQLite integrity quick_check returned '{check_result}' for '{}'",
            path.display()
        )));
    }

    Ok(version)
}

/// Prunes older automatic backup snapshots inside `backup_dir` while always retaining at least
/// `keep_count.max(3)` most recent entries per bucket (SQLite snapshots vs settings backups).
///
/// Never deletes `corrupt-*` archives, symlinks, or unrelated files.
pub fn prune_automatic_backups(backup_dir: &Path, keep_count: usize) -> usize {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return 0;
    };

    let mut db_backups: Vec<(Option<std::time::SystemTime>, String, PathBuf)> = Vec::new();
    let mut settings_backups: Vec<(Option<std::time::SystemTime>, String, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if name.starts_with("corrupt-") {
            continue;
        }

        let modified = meta.modified().ok();
        if (name.starts_with("pre-migration-")
            || name.starts_with("pre_restore-")
            || name.starts_with("pre-restore-")
            || name.starts_with("pre-update-"))
            && !name.starts_with("pre-migration-settings-")
            && name.ends_with(".db")
        {
            db_backups.push((modified, name, path));
        } else if name.starts_with("pre-migration-settings-") && name.ends_with(".json") {
            settings_backups.push((modified, name, path));
        }
    }

    let keep = keep_count.max(3);
    let mut removed = 0usize;

    for bucket in [&mut db_backups, &mut settings_backups] {
        bucket.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, _, path) in bucket.iter().skip(keep) {
            if fs::remove_file(path).is_ok() {
                removed += 1;
            }
        }
    }

    removed
}
