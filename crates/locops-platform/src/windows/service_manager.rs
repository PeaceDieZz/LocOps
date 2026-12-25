//! Windows Service Control Manager (SCM) privileged execution engine with state pre-capture and rollback.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use locops_core::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedOperation, ServiceAction,
};
use locops_core::domain::platform::ServiceStatus;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DISABLED,
    SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
};

use super::to_wide_null;
use crate::helper::validator::ALLOWED_SERVICES;

/// Pinned Caddy release version bundled and supported for in-app installation on Windows.
pub const BUNDLED_CADDY_VERSION: &str = "2.11.9";
/// Pinned official GitHub Releases URL for Caddy Windows amd64 archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_URL: &str =
    "https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_windows_amd64.zip";
/// Pinned SHA-512 of the official `caddy_2.11.9_windows_amd64.zip` archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512: &str =
    "98753d5d42650383d00619ac70917a217141f9e92314185bf6c1b8b439cfcfdf8393da0ebb4675c8cb3b23d29a19aabe99dc5aca64fa1bfc3a1ba22509b06871";
/// Pinned SHA-256 of the official `caddy_2.11.9_windows_amd64.zip` archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256: &str =
    "ad93112d335ee687100c4c9f11bced16ca590377976b7fe7883882b9e797e472";
/// Pinned SHA-256 of the official Windows amd64 `caddy.exe` v2.11.9 bundled by LocOps.
pub const BUNDLED_CADDY_WINDOWS_AMD64_SHA256: &str =
    "2622e239c79df700b0eb92cbd950d1edee365e155a7859f358f0e55f002df591";
/// Upper bound on downloaded Caddy release archive size (64 MiB).
const MAX_BUNDLED_CADDY_ZIP_BYTES: u64 = 64 * 1024 * 1024;
/// Canonical Windows SCM service name for the LocOps-managed Caddy service.
pub const MANAGED_CADDY_SERVICE_NAME: &str = "locops-caddy";
/// Display name for the LocOps-managed Caddy service.
pub const MANAGED_CADDY_DISPLAY_NAME: &str = "LocOps Caddy Gateway";
/// Minimal bootstrap Admin API config written for bundled Caddy (`--config ... --resume`).
/// Empty JSON lets Caddy bind its canonical default `localhost:2019` admin endpoint without
/// conflicting with Caddyfile `/load` reloads that omit an explicit `admin` directive.
pub const CADDY_BOOTSTRAP_JSON: &str = "{}\n";

/// Returns the system-level directory for the LocOps-managed Caddy binary (`%ProgramFiles%\LocOps\caddy`)
/// resolved via `SHGetKnownFolderPath(FOLDERID_ProgramFiles)` rather than untrusted environment variables.
#[must_use]
pub fn managed_caddy_system_dir() -> PathBuf {
    super::security::known_program_files_dir()
        .join("LocOps")
        .join("caddy")
}

/// Returns non-privileged bundled Caddy candidate directories (colocated `caddy/` and `%LOCALAPPDATA%\LocOps\caddy`).
#[must_use]
pub fn bundled_caddy_candidate_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.join("caddy"));
        }
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let candidate = PathBuf::from(local_app_data).join("LocOps").join("caddy");
        if !dirs.iter().any(|d| d.eq(&candidate)) {
            dirs.push(candidate);
        }
    }
    dirs
}

/// Timeout for service state transitions during start/stop/restart operations.
const SERVICE_POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval between SCM status queries.
const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Detailed outcome of a privileged background service operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceExecutionOutcome {
    pub service_name: String,
    pub before_state: ServiceStatus,
    pub after_state: ServiceStatus,
    pub rollback_attempted: bool,
    pub rollback_succeeded: bool,
}

/// Native Windows SCM manager executing privileged service control and installation.
#[derive(Debug, Clone, Default)]
pub struct WindowsServiceManager;

impl WindowsServiceManager {
    /// Creates a new Windows service manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Queries the current status of an allowlisted Windows service.
    pub fn query_service(&self, service_name: &str) -> Result<ServiceStatus, HelperError> {
        self.validate_allowlist(service_name)?;

        let name_w = to_wide_null(service_name);
        // SAFETY: `name_w` is a NUL-terminated UTF-16 string; `OpenSCManagerW`, `OpenServiceW`,
        // `QueryServiceStatusEx`, and `CloseServiceHandle` operate on valid SCM/service handles
        // checked for null and closed on every exit path.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(Self::map_win32_error(
                    GetLastError(),
                    "Failed to open Service Control Manager",
                ));
            }

            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(ServiceStatus::NotFound);
                }
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to open service '{service_name}' for status query"),
                ));
            }

            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed = 0;
            let ok = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);

            if ok == 0 {
                return Err(Self::map_win32_error(
                    GetLastError(),
                    &format!("Failed to query service status for '{service_name}'"),
                ));
            }

            match ssp.dwCurrentState {
                SERVICE_RUNNING => Ok(ServiceStatus::Running),
                SERVICE_STOPPED => Ok(ServiceStatus::Stopped),
                SERVICE_START_PENDING | SERVICE_STOP_PENDING => Ok(ServiceStatus::Unknown),
                _ => Ok(ServiceStatus::Unknown),
            }
        }
    }

    /// Executes a controlled lifecycle transition (`Start`, `Stop`, `Restart`, `Enable`, `Disable`).
    pub fn execute_action(
        &self,
        service_name: &str,
        action: ServiceAction,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.validate_allowlist(service_name)?;

        let before_state = self.query_service(service_name)?;
        if !super::helper_adapter::is_current_process_elevated() {
            super::session_broker::ElevatedSessionBroker::global().execute_elevated(
                PrivilegedOperation::ServiceControl {
                    service_name: service_name.to_string(),
                    action,
                },
            )?;
            let after_state = self.query_service(service_name)?;
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        match action {
            ServiceAction::Start => self.start_service_internal(service_name, before_state),
            ServiceAction::Stop => self.stop_service_internal(service_name, before_state),
            ServiceAction::Restart => self.restart_service_internal(service_name, before_state),
            ServiceAction::Enable => {
                self.configure_start_type_internal(service_name, SERVICE_AUTO_START, before_state)
            }
            ServiceAction::Disable => {
                self.configure_start_type_internal(service_name, SERVICE_DISABLED, before_state)
            }
            ServiceAction::Install => Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Use install_service or provision_bundled_caddy for service installation",
            )),
            ServiceAction::Uninstall => self.uninstall_service(service_name),
        }
    }

    /// Installs an allowlisted background service (e.g. Caddy).
    pub fn install_service(
        &self,
        service_name: &str,
        display_name: &str,
        binary_path: &Path,
        arguments: &[String],
        auto_start: bool,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        self.validate_allowlist(service_name)?;

        let before_state = self.query_service(service_name)?;
        if before_state != ServiceStatus::NotFound {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Service '{service_name}' is already installed"),
            ));
        }

        if !super::helper_adapter::is_current_process_elevated() {
            super::session_broker::ElevatedSessionBroker::global().execute_elevated(
                PrivilegedOperation::ServiceInstall {
                    service_name: service_name.to_string(),
                    display_name: display_name.to_string(),
                    binary_path: binary_path.to_path_buf(),
                    arguments: arguments.to_vec(),
                    auto_start,
                },
            )?;
            let after_state = self.query_service(service_name)?;
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        // Build command line: quote binary path and append arguments
        let quoted_bin = format!("\"{}\"", binary_path.to_string_lossy());
        let full_command = if arguments.is_empty() {
            quoted_bin
        } else {
            let escaped_args: Vec<String> = arguments
                .iter()
                .map(|a| {
                    if a.contains(' ') || a.contains('"') {
                        format!("\"{}\"", a.replace('"', "\\\""))
                    } else {
                        a.clone()
                    }
                })
                .collect();
            format!("{quoted_bin} {}", escaped_args.join(" "))
        };

        let service_name_w = to_wide_null(service_name);
        let display_name_w = to_wide_null(display_name);
        let bin_path_w = to_wide_null(&full_command);

        let start_type = if auto_start {
            SERVICE_AUTO_START
        } else {
            SERVICE_DEMAND_START
        };

        // SAFETY: `service_name_w`, `display_name_w`, and `bin_path_w` are NUL-terminated UTF-16
        // buffers kept alive across `CreateServiceW`; handles are checked for null and closed.
        unsafe {
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
            );
            if scm.is_null() {
                return Err(Self::map_win32_error(
                    GetLastError(),
                    "Failed to open SCM with create service privileges",
                ));
            }

            let svc = CreateServiceW(
                scm,
                service_name_w.as_ptr(),
                display_name_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                start_type,
                SERVICE_ERROR_NORMAL,
                bin_path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );

            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to install service '{service_name}'"),
                ));
            }

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }

        let after_state = self.query_service(service_name)?;

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Stops (if running) and deletes an allowlisted Windows service from SCM.
    ///
    /// Returns `NotFound -> NotFound` idempotently when the service is already absent.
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

        if !super::helper_adapter::is_current_process_elevated() {
            super::session_broker::ElevatedSessionBroker::global().execute_elevated(
                PrivilegedOperation::ServiceUninstall {
                    service_name: service_name.to_string(),
                },
            )?;
            let after_state = self.query_service(service_name)?;
            return Ok(ServiceExecutionOutcome {
                service_name: service_name.to_string(),
                before_state,
                after_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        if before_state == ServiceStatus::Running {
            self.stop_service_internal(service_name, before_state)?;
        }

        let name_w = to_wide_null(service_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16; `OpenSCManagerW`, `OpenServiceW`,
        // `DeleteService`, and `CloseServiceHandle` operate on valid handles checked for null
        // and closed on all exit paths.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(Self::map_win32_error(
                    GetLastError(),
                    "Failed to open SCM for service deletion",
                ));
            }

            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(ServiceExecutionOutcome {
                        service_name: service_name.to_string(),
                        before_state,
                        after_state: ServiceStatus::NotFound,
                        rollback_attempted: false,
                        rollback_succeeded: false,
                    });
                }
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to open service '{service_name}' for deletion"),
                ));
            }

            let ok = DeleteService(svc);
            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);

            if ok == 0 && err != ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to delete service '{service_name}'"),
                ));
            }
        }

        let after_state = self.poll_until_state(service_name, ServiceStatus::NotFound);

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Stages the SHA-256-verified bundled Caddy binary into `%ProgramFiles%\LocOps\caddy`,
    /// creates `caddy.bootstrap.json` if missing, and registers (and optionally starts) `locops-caddy`.
    pub fn provision_bundled_caddy(
        &self,
        auto_start: bool,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        let source_exe = locate_verified_bundled_caddy()?;

        if !super::helper_adapter::is_current_process_elevated() {
            super::session_broker::ElevatedSessionBroker::global()
                .execute_elevated(PrivilegedOperation::ProvisionBundledCaddy { auto_start })?;
            let after_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
            return Ok(ServiceExecutionOutcome {
                service_name: MANAGED_CADDY_SERVICE_NAME.to_string(),
                before_state: ServiceStatus::NotFound,
                after_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        let target_dir = managed_caddy_system_dir();
        super::security::ensure_no_reparse_points(&target_dir)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        fs::create_dir_all(&target_dir).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to create managed Caddy directory {}: {e}",
                    target_dir.display()
                ),
            )
        })?;
        // Harden target_dir so only SYSTEM / Administrators can modify binaries or bootstrap configs
        let managed_dir_sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FXFR;;;BU)";
        super::security::apply_protected_sddl(&target_dir, managed_dir_sddl, true)
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;

        let target_exe = target_dir.join("caddy.exe");
        super::security::ensure_no_reparse_points(&target_exe)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        let target_valid = target_exe.is_file()
            && verify_file_sha256(&target_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256).is_ok();

        if !target_valid {
            super::security::ensure_no_reparse_points(&source_exe)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            let tmp_exe = target_dir.join(format!("caddy.{}.tmp", uuid::Uuid::new_v4().simple()));
            let mut src_f = File::open(&source_exe).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed opening bundled Caddy source {}: {e}",
                        source_exe.display()
                    ),
                )
            })?;
            let mut dst_f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_exe)
                .map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!(
                            "Failed creating staged Caddy temp {}: {e}",
                            tmp_exe.display()
                        ),
                    )
                })?;
            if let Err(e) = std::io::copy(&mut src_f, &mut dst_f).and_then(|_| dst_f.sync_all()) {
                drop(dst_f);
                let _ = fs::remove_file(&tmp_exe);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed copying bundled Caddy binary to {}: {e}",
                        tmp_exe.display()
                    ),
                ));
            }
            drop(dst_f);
            if let Err(err) = verify_file_sha256(&tmp_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
                let _ = fs::remove_file(&tmp_exe);
                return Err(err);
            }
            if target_exe.exists() {
                let _ = fs::remove_file(&target_exe);
            }
            fs::rename(&tmp_exe, &target_exe).map_err(|e| {
                let _ = fs::remove_file(&tmp_exe);
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to finalize bundled Caddy binary at {}: {e}",
                        target_exe.display()
                    ),
                )
            })?;
            super::security::apply_protected_sddl(&target_exe, managed_dir_sddl, true)
                .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;
        }

        if let Some(source_dir) = source_exe.parent() {
            let src_license = source_dir.join("CADDY-LICENSE.txt");
            let dst_license = target_dir.join("CADDY-LICENSE.txt");
            if let Ok(meta) = fs::symlink_metadata(&src_license) {
                if !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && meta.len() <= 512 * 1024
                    && super::security::ensure_no_reparse_points(&src_license).is_ok()
                    && !dst_license.exists()
                {
                    let _ = fs::copy(&src_license, &dst_license);
                }
            }
        }

        let bootstrap_path = target_dir.join("caddy.bootstrap.json");
        super::security::ensure_no_reparse_points(&bootstrap_path)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        let should_rewrite_legacy_bootstrap = fs::read_to_string(&bootstrap_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .is_some_and(|val| {
                val.as_object().is_some_and(|obj| {
                    obj.len() == 1
                        && obj
                            .get("admin")
                            .and_then(|a| a.get("listen"))
                            .and_then(|l| l.as_str())
                            == Some("127.0.0.1:2019")
                })
            });
        if !bootstrap_path.exists() || should_rewrite_legacy_bootstrap {
            super::security::write_restricted_file_atomic(
                &bootstrap_path,
                CADDY_BOOTSTRAP_JSON.as_bytes(),
                managed_dir_sddl,
                true,
            )
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;
        }

        let before_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
        if before_state == ServiceStatus::NotFound {
            let args = vec![
                "run".to_string(),
                "--config".to_string(),
                bootstrap_path.to_string_lossy().to_string(),
                "--resume".to_string(),
            ];
            self.install_service(
                MANAGED_CADDY_SERVICE_NAME,
                MANAGED_CADDY_DISPLAY_NAME,
                &target_exe,
                &args,
                auto_start,
            )?;
        } else {
            let start_type = if auto_start {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            };
            self.configure_start_type_internal(
                MANAGED_CADDY_SERVICE_NAME,
                start_type,
                before_state,
            )?;
        }

        if auto_start {
            let current = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
            if current != ServiceStatus::Running {
                let _ = self.start_service_internal(MANAGED_CADDY_SERVICE_NAME, current)?;
            }
        }

        let after_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
        Ok(ServiceExecutionOutcome {
            service_name: MANAGED_CADDY_SERVICE_NAME.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Safely removes only LocOps-managed Caddy directories (never touches external Caddy installs).
    ///
    /// When running elevated, strictly deletes only `%ProgramFiles%\LocOps\caddy` after verifying
    /// zero NTFS reparse points/junctions across its ancestors (never removes user-writable `%LOCALAPPDATA%`
    /// while elevated). Returns `true` if at least one managed Caddy directory was removed.
    pub fn remove_managed_caddy_files(&self) -> Result<bool, HelperError> {
        if self.query_service(MANAGED_CADDY_SERVICE_NAME)? == ServiceStatus::Running {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Cannot remove bundled Caddy files while 'locops-caddy' service is running; stop or uninstall the service first",
            ));
        }

        let system_dir = managed_caddy_system_dir();
        if super::helper_adapter::is_current_process_elevated() {
            if !system_dir.exists() {
                return Ok(false);
            }
            super::security::ensure_no_reparse_points(&system_dir)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            fs::remove_dir_all(&system_dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to remove managed Caddy directory {}: {e}",
                        system_dir.display()
                    ),
                )
            })?;
            return Ok(true);
        }

        let mut removed_any = false;
        if system_dir.exists() {
            let resp = super::session_broker::ElevatedSessionBroker::global()
                .execute_elevated(PrivilegedOperation::RemoveManagedCaddyFiles)?;
            removed_any = resp
                .after_state
                .as_ref()
                .and_then(|v| v.get("removed"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
        }

        // Remove unprivileged user-local directories directly as current user (with reparse check)
        for dir in bundled_caddy_candidate_dirs() {
            if dir == system_dir || !dir.exists() {
                continue;
            }
            let is_caddy_leaf = dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("caddy"));
            if !is_caddy_leaf {
                continue;
            }
            super::security::ensure_no_reparse_points(&dir)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            fs::remove_dir_all(&dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to remove managed Caddy directory {}: {e}",
                        dir.display()
                    ),
                )
            })?;
            removed_any = true;
        }

        Ok(removed_any)
    }

    // --- Internal Helpers ---

    fn validate_allowlist(&self, service_name: &str) -> Result<(), HelperError> {
        let is_allowed = ALLOWED_SERVICES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(service_name));
        if !is_allowed {
            return Err(HelperError::new(
                HelperErrorCode::DisallowedOperation,
                format!("Service '{service_name}' is not in the privileged helper allowlist"),
            ));
        }
        Ok(())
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

        self.raw_start(service_name)?;

        // Poll for running state
        let after_state = self.poll_until_state(service_name, ServiceStatus::Running);
        if after_state != ServiceStatus::Running {
            // Attempt rollback: stop if start didn't stabilize
            let rollback_ok = self.raw_stop(service_name).is_ok();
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

        self.raw_stop(service_name)?;

        // Poll for stopped state
        let after_state = self.poll_until_state(service_name, ServiceStatus::Stopped);
        if after_state != ServiceStatus::Stopped {
            // Attempt rollback: restart if stop failed
            let rollback_ok = self.raw_start(service_name).is_ok();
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
        if before_state == ServiceStatus::Running {
            let stop_res = self.stop_service_internal(service_name, before_state)?;
            if stop_res.after_state != ServiceStatus::Stopped {
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to stop service '{service_name}' during restart"),
                ));
            }
        }

        self.start_service_internal(service_name, ServiceStatus::Stopped)
    }

    fn configure_start_type_internal(
        &self,
        service_name: &str,
        start_type: u32,
        before_state: ServiceStatus,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        let name_w = to_wide_null(service_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16; `OpenSCManagerW`, `OpenServiceW`,
        // `ChangeServiceConfigW`, and `CloseServiceHandle` operate on valid handles
        // checked for null and closed on every exit path.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(Self::map_win32_error(
                    GetLastError(),
                    "Failed to open SCM for configuration",
                ));
            }

            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to open service '{service_name}' for configuration"),
                ));
            }

            let ok = ChangeServiceConfigW(
                svc,
                SERVICE_NO_CHANGE,
                start_type,
                SERVICE_NO_CHANGE,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );

            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);

            if ok == 0 {
                return Err(Self::map_win32_error(
                    err,
                    &format!("ChangeServiceConfigW failed for '{service_name}'"),
                ));
            }
        }

        let after_state = self.query_service(service_name)?;

        Ok(ServiceExecutionOutcome {
            service_name: service_name.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    fn raw_start(&self, service_name: &str) -> Result<(), HelperError> {
        let name_w = to_wide_null(service_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16; `OpenSCManagerW`, `OpenServiceW`,
        // `StartServiceW`, and `CloseServiceHandle` operate on valid handles
        // checked for null and closed on every exit path.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                let scm_err = GetLastError();
                return Err(Self::map_win32_error(
                    scm_err,
                    "Failed to open SCM for raw start",
                ));
            }

            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_START);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to open service '{service_name}' for raw start"),
                ));
            }

            let ok = StartServiceW(svc, 0, std::ptr::null());
            let err = if ok == 0 { GetLastError() } else { 0 };

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);

            if ok == 0 && err != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(Self::map_win32_error(
                    err,
                    &format!("Raw StartServiceW failed for '{service_name}'"),
                ));
            }
        }
        Ok(())
    }

    fn raw_stop(&self, service_name: &str) -> Result<(), HelperError> {
        let name_w = to_wide_null(service_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16; `OpenSCManagerW`, `OpenServiceW`,
        // `ControlService`, and `CloseServiceHandle` operate on valid handles and an initialized
        // `SERVICE_STATUS` buffer, with all handles closed on every exit path.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                let scm_err = GetLastError();
                return Err(Self::map_win32_error(
                    scm_err,
                    "Failed to open SCM for raw stop",
                ));
            }

            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_STOP);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(Self::map_win32_error(
                    err,
                    &format!("Failed to open service '{service_name}' for raw stop"),
                ));
            }

            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            let err = if ok == 0 { GetLastError() } else { 0 };

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);

            if ok == 0 && err != ERROR_SERVICE_NOT_ACTIVE {
                return Err(Self::map_win32_error(
                    err,
                    &format!("Raw ControlService(STOP) failed for '{service_name}'"),
                ));
            }
        }
        Ok(())
    }

    fn poll_until_state(&self, service_name: &str, target: ServiceStatus) -> ServiceStatus {
        let start = Instant::now();
        while start.elapsed() < SERVICE_POLL_TIMEOUT {
            if let Ok(st) = self.query_service(service_name) {
                if st == target {
                    return st;
                }
            }
            sleep(SERVICE_POLL_INTERVAL);
        }
        self.query_service(service_name)
            .unwrap_or(ServiceStatus::Unknown)
    }

    fn map_win32_error(err: u32, context: &str) -> HelperError {
        match err {
            ERROR_ACCESS_DENIED => HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("{context}: Access Denied (Error {err})"),
            ),
            ERROR_SERVICE_DOES_NOT_EXIST => HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("{context}: Service does not exist (Error {err})"),
            ),
            _ => HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("{context}: Windows SCM error {err}"),
            ),
        }
    }
}

/// Locates bundled `caddy.exe` in managed or colocated directories and verifies its pinned SHA-256.
pub fn locate_verified_bundled_caddy() -> Result<PathBuf, HelperError> {
    let mut candidates = vec![managed_caddy_system_dir()];
    for dir in bundled_caddy_candidate_dirs() {
        if !candidates.iter().any(|c| c == &dir) {
            candidates.push(dir);
        }
    }

    let mut found_unverified = None;
    for dir in candidates {
        let exe = dir.join("caddy.exe");
        if exe.is_file() {
            match verify_file_sha256(&exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
                Ok(()) => return Ok(exe),
                Err(err) => {
                    found_unverified = Some((exe, err));
                }
            }
        }
    }

    if let Some((path, err)) = found_unverified {
        return Err(HelperError::new(
            HelperErrorCode::InvalidArguments,
            format!(
                "Bundled Caddy binary at {} failed integrity verification: {}",
                path.display(),
                err.message
            ),
        ));
    }

    Err(HelperError::new(
        HelperErrorCode::ExecutionFailed,
        "Bundled Caddy binary (caddy.exe) was not found in the LocOps installation directories",
    ))
}

/// Downloads, cryptographically verifies (SHA-512 + SHA-256 on ZIP and SHA-256 on `caddy.exe`),
/// and stages the official pinned Caddy v2.11.9 binary into `%LOCALAPPDATA%\LocOps\caddy`
/// without requiring UAC elevation.
pub fn download_and_stage_bundled_caddy() -> Result<PathBuf, HelperError> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            "LOCALAPPDATA environment variable is not set",
        )
    })?;
    let target_dir = PathBuf::from(local_app_data).join("LocOps").join("caddy");
    fs::create_dir_all(&target_dir).map_err(|e| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            format!(
                "Failed to create bundled Caddy directory {}: {e}",
                target_dir.display()
            ),
        )
    })?;

    let tmp_zip =
        std::env::temp_dir().join(format!("locops-caddy-{}.zip.tmp", uuid::Uuid::new_v4()));
    let download_res = (|| -> Result<(), HelperError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("LocOps/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed initializing HTTPS download client: {e}"),
                )
            })?;

        let mut response = client
            .get(BUNDLED_CADDY_WINDOWS_AMD64_URL)
            .send()
            .map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed downloading Caddy archive: {e}"),
                )
            })?;
        if !response.status().is_success() {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Caddy download returned unexpected HTTP status {}",
                    response.status()
                ),
            ));
        }

        if let Some(len) = response.content_length() {
            if len > MAX_BUNDLED_CADDY_ZIP_BYTES {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!("Caddy download size ({len} bytes) exceeds 64 MiB limit"),
                ));
            }
        }

        let mut out_file = File::create(&tmp_zip).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed creating temp archive {}: {e}", tmp_zip.display()),
            )
        })?;

        let mut total_written: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = response.read(&mut buf).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed reading Caddy archive stream: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            total_written += n as u64;
            if total_written > MAX_BUNDLED_CADDY_ZIP_BYTES {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    "Downloaded Caddy archive exceeded 64 MiB safety cap",
                ));
            }
            out_file.write_all(&buf[..n]).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed writing temp archive {}: {e}", tmp_zip.display()),
                )
            })?;
        }
        out_file.flush().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed flushing temp archive {}: {e}", tmp_zip.display()),
            )
        })?;
        Ok(())
    })();

    if let Err(err) = download_res {
        let _ = fs::remove_file(&tmp_zip);
        return Err(err);
    }

    if let Err(err) = verify_file_sha512(&tmp_zip, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512)
        .and_then(|()| verify_file_sha256(&tmp_zip, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256))
    {
        let _ = fs::remove_file(&tmp_zip);
        return Err(err);
    }

    let extract_res = (|| -> Result<PathBuf, HelperError> {
        let zip_file = File::open(&tmp_zip).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed opening downloaded archive: {e}"),
            )
        })?;
        let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed parsing Caddy ZIP archive: {e}"),
            )
        })?;

        let tmp_exe = target_dir.join("caddy.exe.tmp");
        let target_exe = target_dir.join("caddy.exe");
        let mut extracted_exe = false;

        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed reading ZIP entry #{i}: {e}"),
                )
            })?;
            let Some(enclosed) = entry.enclosed_name() else {
                continue;
            };
            let file_name = enclosed
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();

            if file_name.eq_ignore_ascii_case("caddy.exe") {
                if entry.size() > MAX_BUNDLED_CADDY_ZIP_BYTES {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Extracted caddy.exe exceeds safety limit",
                    ));
                }
                let mut f = File::create(&tmp_exe).map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed creating {}: {e}", tmp_exe.display()),
                    )
                })?;
                std::io::copy(&mut entry, &mut f).map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed extracting caddy.exe: {e}"),
                    )
                })?;
                extracted_exe = true;
            } else if file_name.eq_ignore_ascii_case("LICENSE") && entry.size() <= 512 * 1024 {
                let license_dst = target_dir.join("CADDY-LICENSE.txt");
                if let Ok(mut f) = File::create(&license_dst) {
                    let _ = std::io::copy(&mut entry, &mut f);
                }
            }
        }

        if !extracted_exe {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Downloaded Caddy archive did not contain caddy.exe",
            ));
        }

        if let Err(err) = verify_file_sha256(&tmp_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
            let _ = fs::remove_file(&tmp_exe);
            return Err(err);
        }

        if target_exe.exists() {
            let _ = fs::remove_file(&target_exe);
        }
        fs::rename(&tmp_exe, &target_exe).map_err(|e| {
            let _ = fs::remove_file(&tmp_exe);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed finalizing {}: {e}", target_exe.display()),
            )
        })?;

        let bootstrap_path = target_dir.join("caddy.bootstrap.json");
        if !bootstrap_path.exists() {
            fs::write(&bootstrap_path, CADDY_BOOTSTRAP_JSON).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed writing {}: {e}", bootstrap_path.display()),
                )
            })?;
        }

        Ok(target_exe)
    })();

    let _ = fs::remove_file(&tmp_zip);
    extract_res
}

fn verify_file_digest<D: Digest>(
    path: &Path,
    expected_hex: &str,
    algo_name: &str,
) -> Result<(), HelperError> {
    let mut file = File::open(path).map_err(|e| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            format!(
                "Failed to open {} for {algo_name} check: {e}",
                path.display()
            ),
        )
    })?;
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to read {} for {algo_name} check: {e}",
                    path.display()
                ),
            )
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest_bytes = hasher.finalize();
    let actual_hex: String = digest_bytes.iter().map(|b| format!("{b:02x}")).collect();
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(HelperError::new(
            HelperErrorCode::InvalidArguments,
            format!(
                "{algo_name} mismatch for {}: expected {expected_hex}, got {actual_hex}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Verifies that a file on disk matches an expected lowercase hex SHA-256 digest.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), HelperError> {
    verify_file_digest::<Sha256>(path, expected_hex, "SHA-256")
}

/// Verifies that a file on disk matches an expected lowercase hex SHA-512 digest.
pub fn verify_file_sha512(path: &Path, expected_hex: &str) -> Result<(), HelperError> {
    verify_file_digest::<Sha512>(path, expected_hex, "SHA-512")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn verify_file_sha256_accepts_matching_digest_and_rejects_tampered_file() {
        let mut tmp = NamedTempFile::new().expect("temp file");
        tmp.write_all(b"locops-caddy-test-payload").expect("write");
        let expected = format!("{:x}", Sha256::digest(b"locops-caddy-test-payload"));

        verify_file_sha256(tmp.path(), &expected).expect("matching digest must pass");

        let wrong = "0000000000000000000000000000000000000000000000000000000000000000";
        let err = verify_file_sha256(tmp.path(), wrong).expect_err("mismatch must fail");
        assert_eq!(err.code, HelperErrorCode::InvalidArguments);
    }

    #[test]
    fn managed_and_bootstrap_constants_match_contract() {
        assert_eq!(MANAGED_CADDY_SERVICE_NAME, "locops-caddy");
        assert_eq!(MANAGED_CADDY_DISPLAY_NAME, "LocOps Caddy Gateway");
        assert!(managed_caddy_system_dir()
            .to_string_lossy()
            .ends_with(r"LocOps\caddy"));
        let parsed: serde_json::Value =
            serde_json::from_str(CADDY_BOOTSTRAP_JSON).expect("valid bootstrap json");
        assert!(parsed.is_object());

        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tools")
            .join("packaging")
            .join("caddy-manifest.json");
        let manifest: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(&manifest_path).expect("read caddy-manifest.json"),
        )
        .expect("parse caddy-manifest.json");
        assert_eq!(manifest["version"].as_str(), Some(BUNDLED_CADDY_VERSION));
        assert_eq!(
            manifest["windows_amd64"]["url"].as_str(),
            Some(BUNDLED_CADDY_WINDOWS_AMD64_URL)
        );
        assert_eq!(
            manifest["windows_amd64"]["zip_sha512"].as_str(),
            Some(BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512)
        );
        assert_eq!(
            manifest["windows_amd64"]["zip_sha256"].as_str(),
            Some(BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256)
        );
        assert_eq!(
            manifest["windows_amd64"]["exe_sha256"].as_str(),
            Some(BUNDLED_CADDY_WINDOWS_AMD64_SHA256)
        );
    }
}
