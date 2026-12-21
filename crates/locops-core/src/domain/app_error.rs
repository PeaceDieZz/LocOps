//! Normalized application error model and error taxonomy.
//!
//! Provides machine-readable error codes (`ErrorCode`), error classification (`ErrorCategory`),
//! safe human-readable messages, and optional structured metadata for cross-boundary transport.

use super::errors::DomainError;
use serde::{Deserialize, Serialize};

/// High-level categorization of errors across LocOps subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    /// Domain rules, entity invariants, and state conflicts.
    Domain,
    /// User input or API payload validation failures.
    Validation,
    /// Persistence, SQLite queries, backups, and schema migrations.
    Storage,
    /// Operating system integration, services, and privileged operations.
    Platform,
    /// Reverse-proxy engine (Caddy) configuration, reload, and runtime issues.
    Gateway,
    /// Unclassified or unexpected internal system failures.
    Internal,
}

/// Normalized, machine-readable error codes suitable for IPC transport and localized UI presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    // --- Domain & validation ---
    /// The specified domain name does not conform to RFC standards.
    InvalidDomainName,
    /// The specified upstream target (host:port) is malformed or invalid.
    InvalidUpstreamTarget,
    /// A route with the given domain name is already registered.
    RouteConflict,
    /// The requested project was not found.
    ProjectNotFound,
    /// Input parameters failed validation.
    ValidationFailed,
    /// Requested entity could not be found.
    EntityNotFound,
    /// External locale pack schema, syntax, or metadata validation failure.
    InvalidLocalePack,

    // --- Storage & migrations ---
    /// Generic or low-level SQLite database error.
    DatabaseError,
    /// Schema migration failed.
    MigrationError,
    /// Pre-migration snapshot or backup creation failed.
    BackupError,
    /// Restoration from backup after migration failure failed.
    RollbackError,
    /// Database uniqueness or foreign key constraint violation.
    ConstraintViolation,

    // --- Platform & system ---
    /// Operating system platform integration error.
    PlatformError,
    /// Elevated privilege or permission denied.
    PermissionDenied,
    /// File system or I/O operation failure.
    IoError,

    // --- Gateway ---
    /// Reverse-proxy gateway provider failure.
    GatewayError,

    // --- Internal ---
    /// Unexpected or unhandled internal error.
    InternalError,
}

/// Normalized error envelope transported across Tauri IPC and API boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("[{code:?}] {message}")]
pub struct AppError {
    /// Machine-readable error code.
    pub code: ErrorCode,
    /// Human-readable fallback description (safe for display, free of secrets).
    pub message: String,
    /// High-level subsystem category.
    pub category: ErrorCategory,
    /// Optional structured contextual metadata (e.g. domain name, file path, version).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl AppError {
    /// Creates a new `AppError` without details.
    pub fn new(code: ErrorCode, category: ErrorCategory, message: impl Into<String>) -> Self {
        Self {
            code,
            category,
            message: message.into(),
            details: None,
        }
    }

    /// Attaches structured metadata to this error.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Helper for validation failures.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Validation,
            message,
        )
    }

    /// Helper for internal failures.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, ErrorCategory::Internal, message)
    }

    /// Helper for database failures.
    pub fn database(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::DatabaseError, ErrorCategory::Storage, message)
    }

    /// Helper for not found entities.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::EntityNotFound, ErrorCategory::Storage, message)
    }

    /// Helper for platform failures.
    pub fn platform(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PlatformError, ErrorCategory::Platform, message)
    }

    /// Helper for permission denied errors.
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::PermissionDenied,
            ErrorCategory::Platform,
            message,
        )
    }

    /// Helper for I/O errors.
    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::IoError, ErrorCategory::Platform, message)
    }

    /// Helper for gateway provider errors.
    pub fn gateway(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::GatewayError, ErrorCategory::Gateway, message)
    }
}

impl From<DomainError> for AppError {
    fn from(err: DomainError) -> Self {
        match err {
            DomainError::InvalidDomainName(msg) => {
                AppError::new(ErrorCode::InvalidDomainName, ErrorCategory::Domain, msg)
            }
            DomainError::InvalidUpstreamTarget(msg) => {
                AppError::new(ErrorCode::InvalidUpstreamTarget, ErrorCategory::Domain, msg)
            }
            DomainError::RouteConflict(domain) => AppError::new(
                ErrorCode::RouteConflict,
                ErrorCategory::Domain,
                format!("Domain '{domain}' is already registered"),
            )
            .with_details(serde_json::json!({ "domain": domain })),
            DomainError::ProjectNotFound(id) => AppError::new(
                ErrorCode::ProjectNotFound,
                ErrorCategory::Domain,
                format!("Project '{id}' not found"),
            )
            .with_details(serde_json::json!({ "project_id": id })),
            DomainError::RouteNotFound(id) => AppError::new(
                ErrorCode::EntityNotFound,
                ErrorCategory::Domain,
                format!("Route '{id}' not found"),
            )
            .with_details(serde_json::json!({ "route_id": id })),
            DomainError::CertificateInvalid(msg) => {
                AppError::new(ErrorCode::ValidationFailed, ErrorCategory::Validation, msg)
            }
            DomainError::CertificateNotFound(id) => AppError::new(
                ErrorCode::EntityNotFound,
                ErrorCategory::Domain,
                format!("Certificate '{id}' not found"),
            )
            .with_details(serde_json::json!({ "certificate_id": id })),
            DomainError::CaTrustError(msg) => {
                AppError::new(ErrorCode::PlatformError, ErrorCategory::Platform, msg)
            }
            DomainError::Validation(msg) => {
                AppError::new(ErrorCode::ValidationFailed, ErrorCategory::Validation, msg)
            }
            DomainError::Repository(msg) => {
                AppError::new(ErrorCode::DatabaseError, ErrorCategory::Storage, msg)
            }
            DomainError::Gateway(msg) => {
                AppError::new(ErrorCode::GatewayError, ErrorCategory::Gateway, msg)
            }
            DomainError::Platform(msg) => {
                AppError::new(ErrorCode::PlatformError, ErrorCategory::Platform, msg)
            }
            DomainError::Internal(msg) => {
                AppError::new(ErrorCode::InternalError, ErrorCategory::Internal, msg)
            }
        }
    }
}

impl From<AppError> for DomainError {
    fn from(err: AppError) -> Self {
        match err.category {
            ErrorCategory::Validation => DomainError::Validation(err.message),
            ErrorCategory::Gateway => DomainError::Gateway(err.message),
            ErrorCategory::Storage => DomainError::Repository(err.message),
            ErrorCategory::Platform => DomainError::Platform(err.message),
            ErrorCategory::Domain | ErrorCategory::Internal => DomainError::Internal(err.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_error_serialization_roundtrip() {
        let err = AppError::new(
            ErrorCode::RouteConflict,
            ErrorCategory::Domain,
            "Domain collision",
        )
        .with_details(serde_json::json!({ "domain": "example.loc" }));

        let json = serde_json::to_string(&err).expect("serialization should succeed");
        assert!(json.contains("\"ROUTE_CONFLICT\""));
        assert!(json.contains("\"domain\""));
        assert!(json.contains("\"example.loc\""));

        let deserialized: AppError =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(err, deserialized);
    }

    #[test]
    fn test_from_domain_error_conversions() {
        let de = DomainError::InvalidDomainName("bad..domain".to_string());
        let app_err: AppError = de.into();
        assert_eq!(app_err.code, ErrorCode::InvalidDomainName);
        assert_eq!(app_err.category, ErrorCategory::Domain);
        assert_eq!(app_err.message, "bad..domain");

        let conflict = DomainError::RouteConflict("test.loc".to_string());
        let conflict_err: AppError = conflict.into();
        assert_eq!(conflict_err.code, ErrorCode::RouteConflict);
        assert_eq!(
            conflict_err.details,
            Some(serde_json::json!({ "domain": "test.loc" }))
        );
    }

    #[test]
    fn test_app_error_display() {
        let err = AppError::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Validation,
            "Name cannot be empty",
        );
        let s = err.to_string();
        assert!(s.contains("[ValidationFailed]"));
        assert!(s.contains("Name cannot be empty"));
    }
}
