//! Read-only Docker Engine container discovery port (LOC-0061).
//!
//! Implementations must strictly enforce read-only operations without container mutations,
//! exec operations, arbitrary API paths, or user-supplied CLI flags.

use crate::domain::app_error::AppError;
use crate::domain::docker::DockerDiscoveryReport;

/// Abstract read-only Docker container discovery port.
pub trait DockerDiscoveryPort: std::fmt::Debug + Send + Sync {
    /// Inspects currently running Docker containers and their host port bindings.
    fn discover_running_containers(&self) -> Result<DockerDiscoveryReport, AppError>;
}
