//! SQLite repository implementations of domain ports.

pub mod certificate_repo;
pub mod domain_repo;
pub mod gateway_saved_config_repo;
pub mod gateway_snapshot_repo;
pub mod project_repo;
pub mod route_repo;

pub use certificate_repo::SqliteCertificateRepository;
pub use domain_repo::SqliteDomainRepository;
pub use gateway_saved_config_repo::{
    GatewaySavedConfigEntry, GatewaySavedConfigSummary, SqliteGatewaySavedConfigRepository,
};
pub use gateway_snapshot_repo::{
    GatewayConfigSnapshotEntry, GatewayConfigSnapshotSummary, SqliteGatewaySnapshotRepository,
};
pub use project_repo::SqliteProjectRepository;
pub use route_repo::SqliteRouteRepository;
