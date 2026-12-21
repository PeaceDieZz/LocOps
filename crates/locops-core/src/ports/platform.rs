//! Platform port interfaces for operating system detection, port probing, service queries, and process inspection.

use std::path::PathBuf;

use crate::domain::app_error::AppError;
use crate::domain::platform::{
    DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus, ServiceStatus,
};

/// Port for retrieving operating system information and runtime capabilities.
pub trait PlatformInfoPort: Send + Sync {
    /// Returns the current operating system platform family.
    fn current_platform(&self) -> PlatformKind;

    /// Returns explicit platform capabilities detected for the current environment.
    fn get_capabilities(&self) -> PlatformCapabilities;
}

/// Port for non-destructive local TCP port availability inspection.
pub trait PortInspectorPort: Send + Sync {
    /// Checks whether a local TCP port is available, bound, or restricted.
    fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError>;
}

/// Port for inspecting operating system processes and locating binaries.
pub trait ProcessInspectorPort: Send + Sync {
    /// Searches for an executable binary in the system PATH and standard locations.
    fn find_executable_in_path(&self, binary_name: &str) -> Option<PathBuf>;

    /// Checks whether a process with the given name is currently running.
    fn is_process_running(&self, process_name: &str) -> bool;
}

/// Port for querying background operating system services (SCM on Windows, systemd on Linux).
pub trait ServiceManagerPort: Send + Sync {
    /// Queries the current status of a named background system service without requiring elevated rights.
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError>;
}

/// Port for inspecting host background services, binary paths, and running processes.
pub trait SystemServiceDiscoveryPort: std::fmt::Debug + Send + Sync {
    /// Queries the current status of a named background system service.
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError>;

    /// Resolves the configured executable/command path for a registered OS service.
    fn query_service_binary_path(&self, service_name: &str) -> Option<PathBuf>;

    /// Enumerates OS services whose name or display name matches any keyword (case-insensitive).
    fn enumerate_services_matching(&self, keywords: &[&str]) -> Vec<DiscoveredSystemService>;

    /// Checks whether a process with the given name is currently running.
    fn is_process_running(&self, process_name: &str) -> bool;
}
