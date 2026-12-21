//! Ports layer defining abstract interfaces (traits) for infrastructure and platform adapters.

pub mod certificates;
pub mod diagnostics;
pub mod dns;
pub mod docker;
pub mod firewall;
pub mod gateway;
pub mod helper;
pub mod platform;
pub mod secrets;

pub use certificates::{CaTrustPort, CertificateRepositoryPort, GatewayCertificateDiscoveryPort};
pub use diagnostics::NetworkProbePort;
pub use dns::{DnsResolverPort, DomainRepositoryPort, HostsFilePort};
pub use docker::DockerDiscoveryPort;
pub use firewall::{FirewallDiscoveryPort, FirewallManagerPort};
pub use gateway::GatewayProviderPort;
pub use helper::{HelperHealth, PrivilegedHelperPort};
pub use platform::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
    SystemServiceDiscoveryPort,
};
pub use secrets::SecretStorePort;

use serde::{Deserialize, Serialize};

use crate::domain::errors::DomainError;
use crate::domain::gateway::ConfigDiagnostic;
use crate::domain::models::{DomainName, Project, ProjectId, Route, RouteId};

/// Outcome of a Gateway candidate configuration validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationOutcome {
    pub is_valid: bool,
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub structured_diagnostics: Vec<ConfigDiagnostic>,
}

impl ValidationOutcome {
    /// Creates a successful validation outcome with no warnings.
    #[must_use]
    pub fn success() -> Self {
        Self {
            is_valid: true,
            diagnostics: Vec::new(),
            structured_diagnostics: Vec::new(),
        }
    }

    /// Creates a failed validation outcome with specific diagnostic messages.
    #[must_use]
    pub fn failure(diagnostics: Vec<String>) -> Self {
        Self {
            is_valid: false,
            diagnostics,
            structured_diagnostics: Vec::new(),
        }
    }
}

/// Outcome of applying a candidate route configuration to a Gateway Provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub applied: bool,
    pub active_routes_count: usize,
    pub message: String,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub verification_elapsed_ms: u64,
}

impl ApplyOutcome {
    /// Creates a successful apply outcome.
    #[must_use]
    pub fn success(active_routes_count: usize) -> Self {
        Self {
            applied: true,
            active_routes_count,
            message: format!("successfully applied {active_routes_count} routes to gateway"),
            snapshot_id: None,
            verification_elapsed_ms: 0,
        }
    }

    /// Creates a successful apply outcome with snapshot details.
    #[must_use]
    pub fn success_with_snapshot(
        active_routes_count: usize,
        snapshot_id: String,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            applied: true,
            active_routes_count,
            message: format!("successfully applied {active_routes_count} routes to gateway (snapshot: {snapshot_id})"),
            snapshot_id: Some(snapshot_id),
            verification_elapsed_ms: elapsed_ms,
        }
    }

    /// Creates an apply failure outcome.
    #[must_use]
    pub fn failure(message: String) -> Self {
        Self {
            applied: false,
            active_routes_count: 0,
            message,
            snapshot_id: None,
            verification_elapsed_ms: 0,
        }
    }
}

/// Port defining storage operations for Projects.
pub trait ProjectRepositoryPort: Send + Sync {
    /// Persists or updates a Project entity.
    fn save_project(&self, project: &Project) -> Result<(), DomainError>;

    /// Retrieves a Project by its identifier.
    fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, DomainError>;

    /// Lists all registered Projects.
    fn list_projects(&self) -> Result<Vec<Project>, DomainError>;

    /// Reorders Projects according to the provided identifier order.
    fn reorder_projects(&self, ordered_ids: &[ProjectId]) -> Result<(), DomainError>;

    /// Deletes a Project by identifier. Returns true if removed, false if not found.
    fn delete_project(&self, id: &ProjectId) -> Result<bool, DomainError>;
}

/// Port defining storage operations for reverse-proxy Routes.
pub trait RouteRepositoryPort: Send + Sync {
    /// Persists or updates a Route entity.
    fn save_route(&self, route: &Route) -> Result<(), DomainError>;

    /// Retrieves a Route by its identifier.
    fn get_route(&self, id: &RouteId) -> Result<Option<Route>, DomainError>;

    /// Finds a Route by its domain name.
    fn find_by_domain(&self, domain: &DomainName) -> Result<Option<Route>, DomainError>;

    /// Lists all routes associated with a specific project.
    fn list_routes_for_project(&self, project_id: &ProjectId) -> Result<Vec<Route>, DomainError>;

    /// Lists all active/configured routes in the system.
    fn list_all_routes(&self) -> Result<Vec<Route>, DomainError>;

    /// Deletes a Route by identifier. Returns true if removed, false if not found.
    fn delete_route(&self, id: &RouteId) -> Result<bool, DomainError>;
}
