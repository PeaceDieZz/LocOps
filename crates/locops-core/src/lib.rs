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
