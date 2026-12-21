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
        std::fs::create_dir_all(parent).map_err(|e| {
            StorageError::DatabaseOpenError(format!(
                "Failed to create parent directory '{}': {}",
                parent.display(),
                e
            ))
        })?;
    }

    let conn = Connection::open(path_ref).map_err(|e| {
        StorageError::DatabaseOpenError(format!(
            "Failed to open SQLite database at '{}': {}",
            path_ref.display(),
            e
        ))
    })?;

    // Check schema version BEFORE mutating PRAGMA journal_mode = WAL on newer-version DB files
    let existing_version: usize = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if existing_version > crate::migrations::CURRENT_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchemaVersion {
            found: existing_version,
            supported: crate::migrations::CURRENT_SCHEMA_VERSION,
        });
    }

    configure_connection(&conn)?;
    Ok(conn)
}

/// Opens an ephemeral in-memory SQLite database (primarily for testing).
pub fn open_in_memory() -> Result<Connection, StorageError> {
    let conn = Connection::open_in_memory()?;
    configure_connection(&conn)?;
    Ok(conn)
}
