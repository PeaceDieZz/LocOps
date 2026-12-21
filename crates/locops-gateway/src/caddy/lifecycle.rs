//! Caddy background service lifecycle management service.
//!
//! Coordinates service actions (Start, Stop, Restart, Enable, Disable) via the
//! privileged helper protocol with pre-state capture, post-verification, and discovery update.

use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use locops_core::domain::{
    AppError, CaddyDiscoveryResult, CaddyLifecycleAssessment, CaddyLifecycleOutcome,
    PrivilegedOperation, PrivilegedRequest, ServiceAction, ServiceStatus,
};
use locops_core::ports::PrivilegedHelperPort;

use crate::caddy::discovery::{CaddyDiscoveryService, CADDY_SERVICE_NAMES};

const DEFAULT_LIFECYCLE_POLL_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_LIFECYCLE_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// Service responsible for managing Caddy background service transitions.
#[derive(Debug, Clone)]
pub struct CaddyLifecycleService {
    discovery: CaddyDiscoveryService,
    session_token: String,
    poll_timeout: Duration,
    poll_interval: Duration,
}

impl Default for CaddyLifecycleService {
    fn default() -> Self {
        Self::new()
    }
}

impl CaddyLifecycleService {
    #[must_use]
    pub fn new() -> Self {
        Self {
            discovery: CaddyDiscoveryService::new(),
            session_token: uuid::Uuid::new_v4().to_string(),
            poll_timeout: DEFAULT_LIFECYCLE_POLL_TIMEOUT,
            poll_interval: DEFAULT_LIFECYCLE_POLL_INTERVAL,
        }
    }

    /// Creates a lifecycle service with an explicit discovery service instance.
    #[must_use]
    pub fn with_discovery(discovery: CaddyDiscoveryService) -> Self {
        Self {
            discovery,
            session_token: uuid::Uuid::new_v4().to_string(),
            poll_timeout: DEFAULT_LIFECYCLE_POLL_TIMEOUT,
            poll_interval: DEFAULT_LIFECYCLE_POLL_INTERVAL,
        }
    }

    /// Configures bounded verification polling timing (useful for deterministic unit tests).
    #[must_use]
    pub fn with_poll_timing(mut self, timeout: Duration, interval: Duration) -> Self {
        self.poll_timeout = timeout;
        self.poll_interval = interval;
        self
    }

    /// Configures the session token used for privileged helper requests.
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = token.into();
        self
    }

    /// Evaluates current Caddy installation, service registration, and recommended lifecycle action.
    pub fn assess(&self, helper: Option<&dyn PrivilegedHelperPort>) -> CaddyLifecycleAssessment {
        let discovery = self.discovery.discover(None, None);
        let is_service_registered = discovery.service_status != ServiceStatus::NotFound;
        let service_name = discovery.service_name.clone();

        let recommended_action = if !discovery.is_installed {
            "install_binary".to_string()
        } else if discovery.service_status == ServiceStatus::Running {
            "none".to_string()
        } else if discovery.service_status == ServiceStatus::Stopped {
            "start".to_string()
        } else if !is_service_registered {
            "register_service".to_string()
        } else {
            "inspect".to_string()
        };

        let requires_elevation = if let Some(h) = helper {
            match h.check_health() {
                Ok(health) => !health.is_elevated,
                Err(_) => true,
            }
        } else {
            true
        };

        CaddyLifecycleAssessment {
            discovery,
            is_service_registered,
            service_name,
            recommended_action,
            requires_elevation,
        }
    }

    /// Starts the Caddy background service.
    pub fn start(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        self.execute_action(helper, ServiceAction::Start, service_name, None)
    }

    /// Stops the Caddy background service.
    pub fn stop(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        self.execute_action(helper, ServiceAction::Stop, service_name, None)
    }

    /// Restarts the Caddy background service.
    pub fn restart(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        self.execute_action(helper, ServiceAction::Restart, service_name, None)
    }

    /// Enables automatic startup for the Caddy background service.
    pub fn enable(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        self.execute_action(helper, ServiceAction::Enable, service_name, None)
    }

    /// Disables automatic startup for the Caddy background service.
    pub fn disable(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        self.execute_action(helper, ServiceAction::Disable, service_name, None)
    }

    /// Provisions the bundled Caddy binary and registers/starts the `locops-caddy` service.
    pub fn install_bundled_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        auto_start: bool,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let pre_discovery = self.discovery.discover(None, None);
        let target_service = crate::caddy::discovery::MANAGED_CADDY_SERVICE_NAME;
        let before_status = pre_discovery.service_status;

        let request = PrivilegedRequest::new(
            PrivilegedOperation::ProvisionBundledCaddy { auto_start },
            std::process::id(),
            &self.session_token,
        );

        let response = match helper.execute(&request) {
            Ok(res) => res,
            Err(e) => {
                return Ok(Self::helper_comm_failure_outcome(
                    ServiceAction::Install,
                    target_service,
                    before_status,
                    pre_discovery,
                    e.to_string(),
                ));
            }
        };

        if let Some(err) = response.error {
            return Ok(Self::helper_exec_failure_outcome(
                ServiceAction::Install,
                target_service,
                before_status,
                pre_discovery,
                &err.message,
            ));
        }

        let deadline = Instant::now() + self.poll_timeout;
        let mut post_discovery;
        let mut after_status;
        loop {
            sleep(self.poll_interval);
            post_discovery = self.discovery.discover(None, None);
            after_status = post_discovery.service_status;
            if after_status != ServiceStatus::NotFound || Instant::now() >= deadline {
                break;
            }
        }

        let success =
            after_status != ServiceStatus::NotFound || post_discovery.service_name.is_some();
        let message = if success {
            format!("Successfully installed Caddy service '{target_service}'")
        } else {
            format!(
                "Provisioning completed for '{target_service}', current state: {after_status:?}"
            )
        };

        Ok(CaddyLifecycleOutcome {
            action: ServiceAction::Install,
            success,
            service_name: target_service.to_string(),
            before_status,
            after_status,
            message,
            rollback_attempted: false,
            rollback_succeeded: false,
            discovery: post_discovery,
        })
    }

    /// Stops and removes an allowlisted Caddy service registration from the OS service manager.
    pub fn uninstall_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name_override: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let pre_discovery = self.discovery.discover(None, None);
        let target_service = service_name_override
            .or(pre_discovery.service_name.as_deref())
            .unwrap_or(crate::caddy::discovery::MANAGED_CADDY_SERVICE_NAME)
            .to_string();

        Self::ensure_service_allowlisted(&target_service)?;
        let before_status = pre_discovery.service_status;

        let request = PrivilegedRequest::new(
            PrivilegedOperation::ServiceUninstall {
                service_name: target_service.clone(),
            },
            std::process::id(),
            &self.session_token,
        );

        let response = match helper.execute(&request) {
            Ok(res) => res,
            Err(e) => {
                return Ok(Self::helper_comm_failure_outcome(
                    ServiceAction::Uninstall,
                    &target_service,
                    before_status,
                    pre_discovery,
                    e.to_string(),
                ));
            }
        };

        if let Some(err) = response.error {
            return Ok(Self::helper_exec_failure_outcome(
                ServiceAction::Uninstall,
                &target_service,
                before_status,
                pre_discovery,
                &err.message,
            ));
        }

        let deadline = Instant::now() + self.poll_timeout;
        let mut post_discovery;
        let mut after_status;
        loop {
            sleep(self.poll_interval);
            post_discovery = self.discovery.discover(None, None);
            after_status = post_discovery.service_status;
            if after_status == ServiceStatus::NotFound || Instant::now() >= deadline {
                break;
            }
        }

        let success = after_status == ServiceStatus::NotFound;
        let message = if success {
            format!("Successfully removed Caddy service '{target_service}'")
        } else {
            format!("Uninstall requested for '{target_service}', current state: {after_status:?}")
        };

        Ok(CaddyLifecycleOutcome {
            action: ServiceAction::Uninstall,
            success,
            service_name: target_service.to_string(),
            before_status,
            after_status,
            message,
            rollback_attempted: false,
            rollback_succeeded: false,
            discovery: post_discovery,
        })
    }

    /// Removes LocOps-managed bundled Caddy directories (never deletes external Caddy binaries).
    pub fn remove_bundled_files(
        &self,
        helper: &dyn PrivilegedHelperPort,
    ) -> Result<bool, AppError> {
        let request = PrivilegedRequest::new(
            PrivilegedOperation::RemoveManagedCaddyFiles,
            std::process::id(),
            &self.session_token,
        );

        let response = helper.execute(&request).map_err(|e| {
            AppError::internal(format!("Privileged helper communication failed: {e}"))
        })?;

        if let Some(err) = response.error {
            return Err(AppError::internal(format!(
                "Failed to remove bundled Caddy files: {}",
                err.message
            )));
        }

        let removed = response
            .after_state
            .as_ref()
            .and_then(|v| v.get("removed"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        Ok(removed)
    }

    fn ensure_service_allowlisted(target_service: &str) -> Result<(), AppError> {
        let is_allowlisted = CADDY_SERVICE_NAMES
            .iter()
            .any(|name| name.eq_ignore_ascii_case(target_service))
            || target_service.to_lowercase().starts_with("caddy")
            || target_service.to_lowercase().starts_with("locops")
            || target_service.to_lowercase().contains("gateway");
        if !is_allowlisted {
            return Err(AppError::validation(format!(
                "Service '{target_service}' is not allowlisted for Caddy lifecycle control"
            )));
        }
        Ok(())
    }

    fn helper_comm_failure_outcome(
        action: ServiceAction,
        target_service: &str,
        before_status: ServiceStatus,
        discovery: CaddyDiscoveryResult,
        err_str: String,
    ) -> CaddyLifecycleOutcome {
        let message = if err_str.contains("Access Denied")
            || err_str.contains("Access is denied")
            || err_str.contains("elevation")
            || err_str.contains("PermissionDenied")
        {
            "Access Denied: Administrative privileges are required to manage the background service"
                .to_string()
        } else {
            format!("Privileged helper communication failed: {err_str}")
        };
        CaddyLifecycleOutcome {
            action,
            success: false,
            service_name: target_service.to_string(),
            before_status,
            after_status: before_status,
            message,
            rollback_attempted: false,
            rollback_succeeded: false,
            discovery,
        }
    }

    fn helper_exec_failure_outcome(
        action: ServiceAction,
        target_service: &str,
        before_status: ServiceStatus,
        discovery: CaddyDiscoveryResult,
        err_msg: &str,
    ) -> CaddyLifecycleOutcome {
        let message = if err_msg.contains("Access Denied")
            || err_msg.contains("Access is denied")
            || err_msg.contains("elevation")
            || err_msg.contains("PermissionDenied")
        {
            "Access Denied: Administrative privileges are required to manage the background service"
                .to_string()
        } else {
            format!("Service action {action:?} failed: {err_msg}")
        };
        CaddyLifecycleOutcome {
            action,
            success: false,
            service_name: target_service.to_string(),
            before_status,
            after_status: before_status,
            message,
            rollback_attempted: false,
            rollback_succeeded: false,
            discovery,
        }
    }

    /// Executes an allowlisted lifecycle action with pre-capture and post-discovery verification.
    pub fn execute_action(
        &self,
        helper: &dyn PrivilegedHelperPort,
        action: ServiceAction,
        service_name_override: Option<&str>,
        custom_binary_path: Option<&Path>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        // 1. Pre-operation state capture
        let pre_discovery = self.discovery.discover(custom_binary_path, None);
        let target_service = service_name_override
            .or(pre_discovery.service_name.as_deref())
            .unwrap_or(CADDY_SERVICE_NAMES[0])
            .to_string();

        Self::ensure_service_allowlisted(&target_service)?;

        let before_status = pre_discovery.service_status;

        // 2. Dispatch privileged operation via helper port
        let request = PrivilegedRequest::new(
            PrivilegedOperation::ServiceControl {
                service_name: target_service.clone(),
                action,
            },
            std::process::id(),
            &self.session_token,
        );

        let response = match helper.execute(&request) {
            Ok(res) => res,
            Err(e) => {
                return Ok(Self::helper_comm_failure_outcome(
                    action,
                    &target_service,
                    before_status,
                    pre_discovery,
                    e.to_string(),
                ));
            }
        };

        if let Some(err) = response.error {
            return Ok(Self::helper_exec_failure_outcome(
                action,
                &target_service,
                before_status,
                pre_discovery,
                &err.message,
            ));
        }

        // 3. Bounded polling verification (up to poll_timeout)
        let deadline = Instant::now() + self.poll_timeout;
        let mut post_discovery;
        let mut after_status;
        let mut success;

        loop {
            sleep(self.poll_interval);
            post_discovery = self.discovery.discover(custom_binary_path, None);
            after_status = post_discovery.service_status;

            success = match action {
                ServiceAction::Start | ServiceAction::Restart => {
                    after_status == ServiceStatus::Running || post_discovery.process_running
                }
                ServiceAction::Stop => after_status == ServiceStatus::Stopped,
                ServiceAction::Enable | ServiceAction::Disable => true,
                ServiceAction::Install => after_status != ServiceStatus::NotFound,
                ServiceAction::Uninstall => after_status == ServiceStatus::NotFound,
            };

            if success || Instant::now() >= deadline {
                break;
            }
            // If no service is registered in OS at all, do not spin for 3s on NotFound unless starting
            if before_status == ServiceStatus::NotFound
                && after_status == ServiceStatus::NotFound
                && action != ServiceAction::Start
            {
                break;
            }
        }

        // 4. Automatic rollback if post-verification failed and a reversible prior state existed
        let mut rollback_attempted = false;
        let mut rollback_succeeded = false;

        if !success {
            let rollback_action = match (action, before_status) {
                (ServiceAction::Start, ServiceStatus::Stopped) => Some(ServiceAction::Stop),
                (ServiceAction::Stop, ServiceStatus::Running) => Some(ServiceAction::Start),
                _ => None,
            };

            if let Some(rb_action) = rollback_action {
                rollback_attempted = true;
                let rb_req = PrivilegedRequest::new(
                    PrivilegedOperation::ServiceControl {
                        service_name: target_service.clone(),
                        action: rb_action,
                    },
                    std::process::id(),
                    &self.session_token,
                );
                if let Ok(rb_res) = helper.execute(&rb_req) {
                    if rb_res.error.is_none() {
                        sleep(self.poll_interval);
                        let rb_discovery = self.discovery.discover(custom_binary_path, None);
                        rollback_succeeded = rb_discovery.service_status == before_status;
                        post_discovery = rb_discovery;
                        after_status = post_discovery.service_status;
                    }
                }
            }
        }

        let message = if success {
            format!("Successfully executed {action:?} on service '{target_service}'")
        } else if rollback_attempted && rollback_succeeded {
            format!(
                "Action {action:?} did not reach expected state; automatically rolled back service '{target_service}' to {before_status:?}"
            )
        } else if rollback_attempted {
            format!(
                "Action {action:?} did not reach expected state (current: {after_status:?}); automatic rollback failed"
            )
        } else {
            format!(
                "Action {action:?} executed but service state is {after_status:?} (expected transition)"
            )
        };

        Ok(CaddyLifecycleOutcome {
            action,
            success,
            service_name: target_service.to_string(),
            before_status,
            after_status,
            message,
            rollback_attempted,
            rollback_succeeded,
            discovery: post_discovery,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::application::in_memory::InMemoryPrivilegedHelperAdapter;

    #[test]
    fn test_lifecycle_assess_uninstalled() {
        let service = CaddyLifecycleService::new()
            .with_poll_timing(Duration::from_millis(5), Duration::from_millis(2));
        let assessment = service.assess(None);
        assert!(!assessment.recommended_action.is_empty());
    }

    #[test]
    fn test_lifecycle_execute_with_in_memory_helper() {
        let helper = InMemoryPrivilegedHelperAdapter::new();
        let service = CaddyLifecycleService::new()
            .with_poll_timing(Duration::from_millis(5), Duration::from_millis(2));

        let outcome = service.start(&helper, Some("caddy")).expect("outcome");
        assert_eq!(outcome.action, ServiceAction::Start);
        assert_eq!(outcome.service_name, "caddy");
    }

    #[test]
    fn test_lifecycle_rejects_unallowlisted_service() {
        let helper = InMemoryPrivilegedHelperAdapter::new();
        let service = CaddyLifecycleService::new()
            .with_poll_timing(Duration::from_millis(5), Duration::from_millis(2));

        let err = service
            .start(&helper, Some("malicious_service"))
            .unwrap_err();
        assert!(err.message.contains("not allowlisted"));
    }

    #[test]
    fn test_lifecycle_handles_helper_error() {
        let helper = InMemoryPrivilegedHelperAdapter::new();
        helper.set_default_success(false);

        let service = CaddyLifecycleService::new()
            .with_poll_timing(Duration::from_millis(5), Duration::from_millis(2));
        let outcome = service.stop(&helper, Some("caddy")).expect("outcome");
        assert!(!outcome.success);
        assert!(outcome
            .message
            .contains("Simulated in-memory helper execution error"));
    }
}
