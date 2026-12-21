//! Strongly-typed storage errors for SQLite persistence and migrations.

use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use locops_core::domain::errors::DomainError;
use thiserror::Error;

/// Errors arising from storage operations, SQLite queries, and migrations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Failed to open or initialize database: {0}")]
    DatabaseOpenError(String),

    #[error("SQLite query or execution error: {0}")]
    SqliteError(#[from] rusqlite::Error),

    #[error("Schema migration error at version {version}: {message}")]
    MigrationError { version: usize, message: String },

    #[error("Incompatible database schema version {found} (max supported {supported})")]
    IncompatibleSchemaVersion { found: usize, supported: usize },

    #[error("Pre-migration backup error: {0}")]
    BackupError(String),

    #[error("Migration rollback restoration error: {0}")]
    RollbackError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Entity not found: {0}")]
    NotFound(String),

    #[error("Domain constraint violation: {0}")]
    ConstraintViolation(String),
}

impl From<StorageError> for DomainError {
    fn from(err: StorageError) -> Self {
        DomainError::Repository(err.to_string())
    }
}

impl From<StorageError> for AppError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::DatabaseOpenError(msg) => {
                AppError::new(ErrorCode::DatabaseError, ErrorCategory::Storage, msg)
            }
            StorageError::SqliteError(e) => AppError::new(
                ErrorCode::DatabaseError,
                ErrorCategory::Storage,
                e.to_string(),
            ),
            StorageError::MigrationError { version, message } => AppError::new(
                ErrorCode::MigrationError,
                ErrorCategory::Storage,
                format!("Migration error at version {version}: {message}"),
            )
            .with_details(serde_json::json!({ "version": version })),
            StorageError::IncompatibleSchemaVersion { found, supported } => AppError::new(
                ErrorCode::MigrationError,
                ErrorCategory::Storage,
                format!(
                    "Database schema version {found} exceeds max supported version {supported}"
                ),
            )
            .with_details(serde_json::json!({ "found": found, "supported": supported })),
            StorageError::BackupError(msg) => {
                AppError::new(ErrorCode::BackupError, ErrorCategory::Storage, msg)
            }
            StorageError::RollbackError(msg) => {
                AppError::new(ErrorCode::RollbackError, ErrorCategory::Storage, msg)
            }
            StorageError::NotFound(msg) => {
                AppError::new(ErrorCode::EntityNotFound, ErrorCategory::Storage, msg)
            }
            StorageError::ConstraintViolation(msg) => {
                AppError::new(ErrorCode::ConstraintViolation, ErrorCategory::Storage, msg)
            }
            StorageError::SerializationError(msg) => {
                AppError::new(ErrorCode::InternalError, ErrorCategory::Internal, msg)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_storage_error_to_app_error_mapping() {
        let mig_err = StorageError::MigrationError {
            version: 2,
            message: "syntax error".to_string(),
        };
        let app_err: AppError = mig_err.into();
        assert_eq!(app_err.code, ErrorCode::MigrationError);
        assert_eq!(app_err.category, ErrorCategory::Storage);
        assert_eq!(app_err.details, Some(serde_json::json!({ "version": 2 })));

        let not_found = StorageError::NotFound("project-1".to_string());
        let not_found_app: AppError = not_found.into();
        assert_eq!(not_found_app.code, ErrorCode::EntityNotFound);
        assert_eq!(not_found_app.category, ErrorCategory::Storage);
    }
}
