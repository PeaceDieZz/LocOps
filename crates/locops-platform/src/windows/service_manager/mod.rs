//! Windows Service Control Manager (SCM) privileged execution engine with state pre-capture and rollback.

mod caddy_provisioning;

pub use caddy_provisioning::{
    bundled_caddy_candidate_dirs, download_and_stage_bundled_caddy, locate_verified_bundled_caddy,
    managed_caddy_system_dir, verify_file_sha256, verify_file_sha512, BUNDLED_CADDY_VERSION,
    BUNDLED_CADDY_WINDOWS_AMD64_SHA256, BUNDLED_CADDY_WINDOWS_AMD64_URL,
    BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512,
    CADDY_BOOTSTRAP_JSON, MANAGED_CADDY_DISPLAY_NAME, MANAGED_CADDY_SERVICE_NAME,
};

use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use locops_core::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedOperation, ServiceAction,
};
use locops_core::domain::platform::ServiceStatus;
use serde::{Deserialize, Serialize};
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

    pub(super) fn start_service_internal(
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

    pub(super) fn configure_start_type_internal(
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

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use tempfile::NamedTempFile;

    #[test]
    fn verify_file_sha256_accepts_matching_digest_and_rejects_tampered_file() {
        let mut tmp = NamedTempFile::new().expect("temp file");
        tmp.write_all(b"locops-caddy-test-payload").expect("write");
        let expected = format!("{:x}", sha2::Sha256::digest(b"locops-caddy-test-payload"));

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
