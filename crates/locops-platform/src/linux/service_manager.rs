//! Linux systemd privileged service management engine with state pre-capture and rollback.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use locops_core::domain::helper::{HelperError, HelperErrorCode, ServiceAction};
use locops_core::domain::platform::ServiceStatus;
use serde::{Deserialize, Serialize};

use crate::helper::validator::ALLOWED_SERVICES;
use crate::process_exec::{run_command_with_timeout, DEFAULT_COMMAND_TIMEOUT};

const SYSTEMCTL_CANDIDATES: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];

/// Timeout for service state transitions during start/stop/restart operations.
const SERVICE_POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval between systemctl status queries.
const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Detailed outcome of a privileged background service operation on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceExecutionOutcome {
    pub service_name: String,
    pub before_state: ServiceStatus,
    pub after_state: ServiceStatus,
    pub rollback_attempted: bool,
    pub rollback_succeeded: bool,
}

/// Native Linux systemd manager executing privileged service control and unit installation.
#[derive(Debug, Clone, Default)]
pub struct LinuxServiceManager;

impl LinuxServiceManager {
    /// Creates a new Linux service manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Validates that the specified service name is in the strict allowlist.
    fn validate_allowlist(&self, service_name: &str) -> Result<(), HelperError> {
        if !ALLOWED_SERVICES.contains(&service_name) {
            return Err(HelperError::new(
                HelperErrorCode::DisallowedOperation,
                format!("Service '{service_name}' is not in the privileged allowlist"),
            ));
        }
        Ok(())
    }

    /// Queries the current status of an allowlisted Linux service via systemctl.
    pub fn query_service(&self, service_name: &str) -> Result<ServiceStatus, HelperError> {
        self.validate_allowlist(service_name)?;

        let systemctl_bin =
            super::resolve_root_owned_system_binary(SYSTEMCTL_CANDIDATES, "systemctl")
                .map_err(|e| HelperError::new(HelperErrorCode::ExecutionFailed, e.message))?;

        let mut cmd = Command::new(&systemctl_bin);
        cmd.arg("is-active").arg(service_name);
        let output = match run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT) {
            Ok(out) => out,
            Err(e) => {
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to invoke systemctl is-active: {}", e.message),
                ));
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

    /// Polls systemctl status until the target state is reached or timeout expires.
    fn poll_until_state(&self, service_name: &str, target_state: ServiceStatus) -> ServiceStatus {
        let deadline = Instant::now() + SERVICE_POLL_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(st) = self.query_service(service_name) {
                if st == target_state {
                    return st;
                }
            }
            sleep(SERVICE_POLL_INTERVAL);
        }
        self.query_service(service_name)
            .unwrap_or(ServiceStatus::Unknown)
    }

    /// Executes a systemctl command directly with argument list (never through shell).
    fn run_systemctl(&self, args: &[&str]) -> Result<(), HelperError> {
        let systemctl_bin =
            super::resolve_root_owned_system_binary(SYSTEMCTL_CANDIDATES, "systemctl")
                .map_err(|e| HelperError::new(HelperErrorCode::ExecutionFailed, e.message))?;
        let mut cmd = Command::new(&systemctl_bin);
        cmd.args(args);
        let output = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to invoke systemctl {:?}: {}", args, e.message),
            )
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let details = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("Exit code: {:?}", output.status.code())
            };
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("systemctl {:?} failed: {details}", args),
            ));
        }

        Ok(())
    }

    /// Generates hardened systemd unit file content for the service.
    #[must_use]
    pub fn generate_unit_file(
        display_name: &str,
        binary_path: &Path,
        arguments: &[String],
    ) -> String {
        let safe_display: String = display_name.chars().filter(|c| !c.is_control()).collect();
        let bin_str = binary_path
            .display()
            .to_string()
            .replace(['"', '\r', '\n', '\\'], "");
        let quoted_bin = format!("\"{bin_str}\"");
        let exec_start = if arguments.is_empty() {
            quoted_bin.clone()
        } else {
            let quoted_args: Vec<String> = arguments
                .iter()
                .map(|a| {
                    let clean: String =
                        a.chars().filter(|c| !c.is_control() && *c != '"').collect();
                    format!("\"{clean}\"")
                })
                .collect();
            format!("{quoted_bin} {}", quoted_args.join(" "))
        };

        format!(
            "[Unit]\n\
             Description={safe_display} (managed by LocOps)\n\
             After=network.target network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=notify\n\
             DynamicUser=yes\n\
             NoNewPrivileges=true\n\
             StateDirectory=caddy\n\
             ConfigurationDirectory=caddy\n\
             ExecStart={exec_start}\n\
             ExecReload={quoted_bin} \"reload\"\n\
             TimeoutStopSec=5s\n\
             LimitNOFILE=1048576\n\
             LimitNPROC=512\n\
             PrivateTmp=true\n\
             ProtectSystem=full\n\
             CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n",
        )
    }

    /// Installs and configures a systemd service unit file at `/etc/systemd/system/{service_name}.service`.
    pub fn install_service(
        &self,
        service_name: &str,
        display_name: &str,
        binary_path: &Path,
        arguments: &[String],
        auto_start: bool,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.validate_allowlist(service_name)?;

        if !binary_path.exists() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Binary path does not exist: {}", binary_path.display()),
            ));
        }

        let before_state = self
            .query_service(service_name)
            .unwrap_or(ServiceStatus::NotFound);

        let unit_path = PathBuf::from(format!("/etc/systemd/system/{service_name}.service"));

        // Refuse overwriting foreign non-LocOps systemd units.
        let backup_content = match fs::symlink_metadata(&unit_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(HelperError::new(
                        HelperErrorCode::DisallowedOperation,
                        format!(
                            "Refusing to overwrite symlink/non-regular unit file {}",
                            unit_path.display()
                        ),
                    ));
                }
                let existing = fs::read_to_string(&unit_path).map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!(
                            "Failed reading existing unit file {}: {e}",
                            unit_path.display()
                        ),
                    )
                })?;
                if !existing.contains("(managed by LocOps)") {
                    return Err(HelperError::new(
                        HelperErrorCode::DisallowedOperation,
                        format!(
                            "Refusing to overwrite existing unmanaged systemd unit '{}'",
                            unit_path.display()
                        ),
                    ));
                }
                Some(existing.into_bytes())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed inspecting unit file {}: {e}", unit_path.display()),
                ));
            }
        };

        let unit_content = Self::generate_unit_file(display_name, binary_path, arguments);

        if let Err(e) = fs::write(&unit_path, unit_content.as_bytes()) {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to write unit file {}: {e}", unit_path.display()),
            ));
        }

        // Reload systemd daemon
        if let Err(e) = self.run_systemctl(&["daemon-reload"]) {
            // Rollback unit file
            let file_ok = Self::rollback_unit_file(&unit_path, backup_content.as_deref());
            let reload_ok = self.run_systemctl(&["daemon-reload"]).is_ok();
            return Err(e.with_rollback(true, file_ok && reload_ok));
        }

        if auto_start {
            if let Err(e) = self.run_systemctl(&["enable", service_name]) {
                let file_ok = Self::rollback_unit_file(&unit_path, backup_content.as_deref());
                let reload_ok = self.run_systemctl(&["daemon-reload"]).is_ok();
                return Err(e.with_rollback(true, file_ok && reload_ok));
            }

            if let Err(e) = self.run_systemctl(&["start", service_name]) {
                let disable_ok = self.run_systemctl(&["disable", service_name]).is_ok();
                let file_ok = Self::rollback_unit_file(&unit_path, backup_content.as_deref());
                let reload_ok = self.run_systemctl(&["daemon-reload"]).is_ok();
                return Err(e.with_rollback(true, disable_ok && file_ok && reload_ok));
            }
        }

        let after_state = self
            .query_service(service_name)
            .unwrap_or(ServiceStatus::Unknown);

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Rolls back unit file to previous content or deletes if new.
    fn rollback_unit_file(unit_path: &Path, backup_content: Option<&[u8]>) -> bool {
        if let Some(content) = backup_content {
            fs::write(unit_path, content).is_ok()
        } else {
            match fs::remove_file(unit_path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            }
        }
    }

    /// Executes a service state transition with pre-capture and automated rollback on failure.
    pub fn execute_action(
        &self,
        service_name: &str,
        action: ServiceAction,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.validate_allowlist(service_name)?;

        let before_state = self.query_service(service_name)?;

        match action {
            ServiceAction::Start => self.start_service_internal(service_name, before_state),
            ServiceAction::Stop => self.stop_service_internal(service_name, before_state),
            ServiceAction::Restart => self.restart_service_internal(service_name, before_state),
            ServiceAction::Enable => {
                self.run_systemctl(&["enable", service_name])?;
                let after_state = self.query_service(service_name)?;
                Ok(ServiceExecutionOutcome {
                    service_name: service_name.to_string(),
                    before_state,
                    after_state,
                    rollback_attempted: false,
                    rollback_succeeded: false,
                })
            }
            ServiceAction::Disable => {
                self.run_systemctl(&["disable", service_name])?;
                let after_state = self.query_service(service_name)?;
                Ok(ServiceExecutionOutcome {
                    service_name: service_name.to_string(),
                    before_state,
                    after_state,
                    rollback_attempted: false,
                    rollback_succeeded: false,
                })
            }
            ServiceAction::Install => Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Use install_service to register a Linux systemd service",
            )),
            ServiceAction::Uninstall => self.uninstall_service(service_name),
        }
    }

    /// Stops (if active), disables, and removes a LocOps-managed Linux systemd unit file.
    pub fn uninstall_service(
        &self,
        service_name: &str,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.validate_allowlist(service_name)?;

        let before_state = self.query_service(service_name)?;
        if before_state == ServiceStatus::NotFound {
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state: ServiceStatus::NotFound,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        if before_state == ServiceStatus::Running {
            self.stop_service_internal(service_name, before_state)?;
        }

        let _ = self.run_systemctl(&["disable", service_name]);

        let unit_path = PathBuf::from(format!("/etc/systemd/system/{service_name}.service"));
        if unit_path.exists() {
            fs::remove_file(&unit_path).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to remove systemd unit {}: {e}", unit_path.display()),
                )
            })?;
            let _ = self.run_systemctl(&["daemon-reload"]);
        }

        let after_state = self
            .query_service(service_name)
            .unwrap_or(ServiceStatus::NotFound);

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    fn start_service_internal(
        &self,
        service_name: &str,
        before_state: ServiceStatus,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        if before_state == ServiceStatus::Running {
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state: ServiceStatus::Running,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        self.run_systemctl(&["start", service_name])?;

        let after_state = self.poll_until_state(service_name, ServiceStatus::Running);
        if after_state != ServiceStatus::Running {
            let rollback_ok = self.run_systemctl(&["stop", service_name]).is_ok();
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Service '{service_name}' failed to transition to Running state (current: {after_state:?})"
                ),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    fn stop_service_internal(
        &self,
        service_name: &str,
        before_state: ServiceStatus,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        if before_state == ServiceStatus::Stopped {
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state: ServiceStatus::Stopped,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        self.run_systemctl(&["stop", service_name])?;

        let after_state = self.poll_until_state(service_name, ServiceStatus::Stopped);
        if after_state != ServiceStatus::Stopped {
            let rollback_ok = self.run_systemctl(&["start", service_name]).is_ok();
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Service '{service_name}' failed to transition to Stopped state (current: {after_state:?})"
                ),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    fn restart_service_internal(
        &self,
        service_name: &str,
        before_state: ServiceStatus,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.run_systemctl(&["restart", service_name])?;

        let after_state = self.poll_until_state(service_name, ServiceStatus::Running);
        if after_state != ServiceStatus::Running {
            let rollback_ok = if before_state == ServiceStatus::Stopped {
                self.run_systemctl(&["stop", service_name]).is_ok()
            } else {
                self.run_systemctl(&["start", service_name]).is_ok()
            };
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to restart service '{service_name}' (current: {after_state:?})"),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }
}
