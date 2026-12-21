//! Domain error types for LocOps business rules and invariants.

use serde::{Deserialize, Serialize};

/// Represents an error occurring within domain or application boundaries.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainError {
    #[error("invalid domain name: {0}")]
    InvalidDomainName(String),

    #[error("invalid upstream target: {0}")]
    InvalidUpstreamTarget(String),

    #[error("route conflict: domain '{0}' is already registered")]
    RouteConflict(String),

    #[error("project '{0}' not found")]
    ProjectNotFound(String),

    #[error("route '{0}' not found")]
    RouteNotFound(String),

    #[error("invalid certificate: {0}")]
    CertificateInvalid(String),

    #[error("certificate '{0}' not found")]
    CertificateNotFound(String),

    #[error("CA trust error: {0}")]
    CaTrustError(String),

    #[error("validation failure: {0}")]
    Validation(String),

    #[error("repository failure: {0}")]
    Repository(String),

    #[error("gateway provider failure: {0}")]
    Gateway(String),

    #[error("platform operation failure: {0}")]
    Platform(String),

    #[error("internal failure: {0}")]
    Internal(String),
}
