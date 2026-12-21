//! Platform domain models, OS capability descriptors, and status types.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Identifies the underlying operating system family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlatformKind {
    /// Microsoft Windows (10/11 x64/arm64)
    Windows,
    /// Linux (Ubuntu, Debian, Fedora, Arch)
    Linux,
    /// Unsupported or unrecognized platform
    Unsupported,
}

impl std::fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Windows => write!(f, "windows"),
            Self::Linux => write!(f, "linux"),
            Self::Unsupported => write!(f, "unsupported"),
        }
    }
}

/// Explicit OS capabilities reported at runtime without pretending feature parity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    /// Operating system platform family.
    pub platform: PlatformKind,
    /// Human-readable OS version string (e.g. "Windows 11 Pro 23H2", "Ubuntu 24.04 LTS").
    pub os_version: String,
    /// Architecture (e.g. "x86_64", "aarch64").
    pub os_arch: String,
    /// Whether a privileged helper is installed and reachable.
    pub has_privileged_helper: bool,
    /// Whether background system services (SCM / systemd) can be queried and managed.
    pub supports_system_services: bool,
    /// Whether local firewall rules can be inspected and updated.
    pub supports_firewall_management: bool,
    /// Active firewall backend name, if available (e.g. "netsh", "nftables", "iptables").
    pub firewall_backend: Option<String>,
    /// Whether the platform provides a native credential vault / keyring.
    pub supports_credential_vault: bool,
}

/// Status of a local TCP port probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PortStatus {
    /// Port is available for binding.
    Available,
    /// Port is already bound by another process or service.
    Bound {
        /// Binding scope (e.g. "127.0.0.1", "0.0.0.0").
        scope: String,
    },
    /// Binding failed due to insufficient permissions (e.g. privileged port < 1024).
    PermissionDenied,
    /// Port conflict or socket creation failure with detailed reason.
    Conflict {
        /// Explanation of the conflict.
        reason: String,
    },
}

impl PortStatus {
    /// Returns `true` if the port is completely free to bind.
    #[must_use]
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    /// Returns `true` if the port is bound by another service.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        matches!(self, Self::Bound { .. })
    }
}

/// Normalized status of an operating system service (e.g. Caddy, systemd unit, Windows service).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    /// Service is actively running.
    Running,
    /// Service is stopped / inactive.
    Stopped,
    /// Service is not registered in the OS service manager.
    NotFound,
    /// Access to service manager or service was denied.
    PermissionDenied,
    /// Service state cannot be determined or is transitioning.
    Unknown,
}

impl ServiceStatus {
    /// Returns `true` if the service is currently running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }
}

/// Metadata about a running or detected OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Operating system process ID.
    pub pid: u32,
    /// Process name (e.g. "caddy", "locops").
    pub name: String,
    /// Absolute executable path, if resolvable without elevation.
    pub exe_path: Option<String>,
}

/// Discovered background system service metadata from OS service manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSystemService {
    pub name: String,
    pub display_name: String,
    pub binary_path: Option<PathBuf>,
    pub status: ServiceStatus,
}
