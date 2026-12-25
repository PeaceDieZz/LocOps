//! Linux platform adapter for capability detection, process lookup, and systemd queries.

use std::path::PathBuf;
use std::process::Command;

use locops_core::domain::{
    AppError, DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus,
    ServiceStatus,
};
use locops_core::ports::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
    SystemServiceDiscoveryPort,
};

use crate::port_inspector::NativePortInspector;
use crate::process_exec::{run_command_with_timeout, DEFAULT_COMMAND_TIMEOUT};

pub mod firewall;
pub mod firewall_manager;
pub mod helper_adapter;
pub mod secret_delivery;
pub mod service_manager;

pub use firewall::{parse_iptables_output, LinuxFirewallAdapter};
pub use firewall_manager::LinuxFirewallManager;
pub use helper_adapter::{is_current_process_elevated, LinuxPrivilegedHelperAdapter};
pub use secret_delivery::LinuxServiceSecretManager;
pub use service_manager::LinuxServiceManager;

/// Resolves a verified root-owned, non-world-writable system executable from allowlisted
/// system paths (`candidates`), preventing `PATH` / symlink hijacking under `root`.
pub(crate) fn resolve_root_owned_system_binary(
    candidates: &[&str],
    tool_label: &str,
) -> Result<PathBuf, AppError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    for raw in candidates {
        let path = PathBuf::from(raw);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(&path) else {
            continue;
        };
        let Ok(canon_meta) = std::fs::symlink_metadata(&canon) else {
            continue;
        };
        if !canon_meta.file_type().is_file() {
            continue;
        }
        if canon_meta.uid() != 0 || (canon_meta.permissions().mode() & 0o022) != 0 {
            continue;
        }
        return Ok(canon);
    }

    Err(AppError::platform(format!(
        "No root-owned secure binary found for {tool_label} in {:?}",
        candidates
    )))
}

/// Linux platform adapter.
#[derive(Debug, Clone, Default)]
pub struct LinuxPlatformAdapter {
    port_inspector: NativePortInspector,
}

impl LinuxPlatformAdapter {
    /// Creates a new Linux platform adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            port_inspector: NativePortInspector::new(),
        }
    }
}

impl PlatformInfoPort for LinuxPlatformAdapter {
    fn current_platform(&self) -> PlatformKind {
        PlatformKind::Linux
    }

    fn get_capabilities(&self) -> PlatformCapabilities {
        // Read os-release if available
        let os_version = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|content| {
                for line in content.lines() {
                    if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                        return Some(val.trim_matches('"').to_string());
                    }
                }
                None
            })
            .unwrap_or_else(|| "Linux (generic)".to_string());

        // Check firewall backend (only iptables is implemented on Linux)
        let firewall_backend = if PathBuf::from("/usr/sbin/iptables").exists()
            || PathBuf::from("/usr/bin/iptables").exists()
        {
            Some("iptables".to_string())
        } else {
            None
        };

        PlatformCapabilities {
            platform: PlatformKind::Linux,
            os_version,
            os_arch: std::env::consts::ARCH.to_string(),
            has_privileged_helper: PathBuf::from("/run/locops/helper.sock").exists(),
            supports_system_services: true,
            supports_firewall_management: firewall_backend.is_some(),
            firewall_backend,
            supports_credential_vault: true,
        }
    }
}

impl PortInspectorPort for LinuxPlatformAdapter {
    fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError> {
        self.port_inspector.check_tcp_port(port)
    }
}

impl ProcessInspectorPort for LinuxPlatformAdapter {
    fn find_executable_in_path(&self, binary_name: &str) -> Option<PathBuf> {
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(binary_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }

        // Standard Linux locations
        for standard_dir in &["/usr/local/bin", "/usr/bin", "/bin", "/opt/caddy/bin"] {
            let candidate = PathBuf::from(standard_dir).join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }

        None
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        // Unprivileged check via /proc
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if let Ok(comm) = std::fs::read_to_string(path.join("comm")) {
                        if comm.trim().eq_ignore_ascii_case(process_name) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
}

impl ServiceManagerPort for LinuxPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        // Validate service name: non-empty, no leading '-', alphanumeric/hyphen/underscore/dot only
        if service_name.is_empty()
            || service_name.starts_with('-')
            || service_name.len() > 128
            || !service_name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(AppError::validation("Invalid service name format"));
        }

        // Execute unprivileged `systemctl is-active -- <service_name>` with bounded timeout
        let mut cmd = Command::new("systemctl");
        cmd.arg("is-active").arg("--").arg(service_name);
        let output = match run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT) {
            Ok(out) => out,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("NotFound") || msg.contains("No such file") {
                    return Ok(ServiceStatus::NotFound);
                }
                return Err(e);
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout)
            .trim()
            .to_lowercase();
        match stdout.as_str() {
            "active" => Ok(ServiceStatus::Running),
            "inactive" | "failed" | "deactivating" => Ok(ServiceStatus::Stopped),
            "unknown" => Ok(ServiceStatus::NotFound),
            _ => {
                if output.status.code() == Some(4) {
                    Ok(ServiceStatus::NotFound)
                } else if output.status.code() == Some(3) {
                    Ok(ServiceStatus::Stopped)
                } else {
                    Ok(ServiceStatus::Unknown)
                }
            }
        }
    }
}

impl SystemServiceDiscoveryPort for LinuxPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        ServiceManagerPort::query_service_status(self, service_name)
    }

    fn query_service_binary_path(&self, service_name: &str) -> Option<PathBuf> {
        if service_name.is_empty()
            || service_name.starts_with('-')
            || service_name.len() > 128
            || !service_name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return None;
        }
        let mut cmd = Command::new("systemctl");
        cmd.args(["show", "-p", "ExecStart", "--", service_name]);
        let output = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT).ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let start_idx = text.find("path=")?;
        let after = &text[start_idx + 5..];
        let path_str = after
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(';');
        if path_str.is_empty() {
            return None;
        }
        let path = PathBuf::from(path_str);
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    }

    fn enumerate_services_matching(&self, keywords: &[&str]) -> Vec<DiscoveredSystemService> {
        let mut cmd = Command::new("systemctl");
        cmd.args([
            "list-unit-files",
            "--type=service",
            "--no-legend",
            "--no-pager",
        ]);
        let Ok(output) = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT) else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let lower_kw: Vec<String> = keywords.iter().map(|k| k.to_ascii_lowercase()).collect();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut out = Vec::new();
        for line in stdout.lines() {
            if let Some(unit) = line.split_whitespace().next() {
                let name = unit.strip_suffix(".service").unwrap_or(unit).to_string();
                let lower = name.to_ascii_lowercase();
                if lower_kw.iter().any(|k| lower.contains(k)) {
                    let status = ServiceManagerPort::query_service_status(self, &name)
                        .unwrap_or(ServiceStatus::Unknown);
                    let binary_path = self.query_service_binary_path(&name);
                    out.push(DiscoveredSystemService {
                        display_name: name.clone(),
                        name,
                        binary_path,
                        status,
                    });
                }
            }
        }
        out
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        ProcessInspectorPort::is_process_running(self, process_name)
    }
}
