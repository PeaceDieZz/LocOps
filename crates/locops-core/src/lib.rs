//! LocOps Core Domain and Application library.
//!
//! This crate contains pure business logic, domain entities, value objects,
//! ports (traits), and application use cases. It has ZERO dependencies on Tauri,
//! UI frameworks, SQLite, Caddy, or operating system APIs.

pub mod application;
pub mod domain;
pub mod ports;

pub use application::{
    CertificateService, InMemoryCaTrustAdapter, InMemoryCertificateRepository,
    InMemoryProjectRepository, InMemoryRouteRepository, MockGatewayProvider,
    OperationalChangeCoordinator, ProjectService, RegisterRouteCommand, RouteService,
};
pub use domain::{
    AppError, CaTrustStatus, CertificateMetadata, CertificateSource, CertificateStatus,
    ChangeOperation, ChangeRecord, ConfigDiffMeta, ConfigDiffReport, DomainError, DomainName,
    ErrorCategory, ErrorCode, ImportCertificateCommand, ManagedStateSnapshot, Project, ProjectId,
    Route, RouteId, RouteStatus, TlsMode, UpstreamTarget,
};
pub use ports::{
    ApplyOutcome, CaTrustPort, CertificateRepositoryPort, GatewayCertificateDiscoveryPort,
    GatewayProviderPort, ProjectRepositoryPort, RouteRepositoryPort, ValidationOutcome,
};

/// Returns the current UTC Unix timestamp in whole seconds (0 if system clock predates epoch).
#[must_use]
pub fn current_epoch_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns the current UTC Unix timestamp in signed whole seconds for schemas storing `i64`.
#[must_use]
pub fn current_epoch_s_i64() -> i64 {
    i64::try_from(current_epoch_s()).unwrap_or(i64::MAX)
}
