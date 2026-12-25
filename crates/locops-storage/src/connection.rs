//! SQLite connection initialization and standard PRAGMA configuration.

use rusqlite::Connection;
use std::path::Path;

use crate::errors::StorageError;

/// Initializes and tunes a SQLite connection according to ADR-0011 specifications.
///
/// Sets:
/// - `journal_mode = WAL` (concurrent readers with single writer)
/// - `foreign_keys = ON` (referential integrity)
/// - `busy_timeout = 5000` (wait up to 5s if locked)
/// - `synchronous = NORMAL` (recommended for WAL)
pub fn configure_connection(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA synchronous = NORMAL;
        "#,
    )?;
    Ok(())
}

/// Opens or creates a file-backed SQLite database at the specified path.
pub fn open_database<P: AsRef<Path>>(path: P) -> Result<Connection, StorageError> {
    let path_ref = path.as_ref();
    if let Some(parent) = path_ref.parent() {
        #[cfg(unix)]
        let created_dir = !parent.exists();
        std::fs::create_dir_all(parent).map_err(|e| {
            StorageError::DatabaseOpenError(format!(
                "Failed to create parent directory '{}': {}",
                parent.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        if created_dir {
            restrict_unix_dir_permissions(parent);
        }
    }

    let conn = Connection::open(path_ref).map_err(|e| {
        StorageError::DatabaseOpenError(format!(
            "Failed to open SQLite database at '{}': {}",
            path_ref.display(),
            e
        ))
    })?;

    #[cfg(unix)]
    restrict_unix_db_permissions(path_ref);

    // Check schema version BEFORE mutating PRAGMA journal_mode = WAL on newer-version DB files
    let existing_version_raw: i64 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    let existing_version = usize::try_from(existing_version_raw).unwrap_or(0);
    if existing_version > crate::migrations::CURRENT_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchemaVersion {
            found: existing_version,
            supported: crate::migrations::CURRENT_SCHEMA_VERSION,
        });
    }

    configure_connection(&conn)?;
    #[cfg(unix)]
    restrict_unix_db_permissions(path_ref);

    Ok(conn)
}

#[cfg(unix)]
fn restrict_unix_dir_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
}

#[cfg(unix)]
fn restrict_unix_db_permissions(db_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let p = std::path::PathBuf::from(os);
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

/// Opens an ephemeral in-memory SQLite database (primarily for testing).
pub fn open_in_memory() -> Result<Connection, StorageError> {
    let conn = Connection::open_in_memory()?;
    configure_connection(&conn)?;
    Ok(conn)
}
