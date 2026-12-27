//! Linux native Privileged Helper adapter executing allowlisted operations.

use locops_core::domain::app_error::AppError;
use locops_core::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedOperation, PrivilegedRequest, PrivilegedResponse,
    HELPER_PROTOCOL_VERSION,
};
use locops_core::domain::platform::PlatformKind;
use locops_core::ports::{HelperHealth, PrivilegedHelperPort};

use super::firewall_manager::LinuxFirewallManager;
use super::secret_delivery::LinuxServiceSecretManager;
use super::service_manager::LinuxServiceManager;
use crate::dns::ManagedHostsManager;
use crate::helper::authorization::verify_session_token;
use crate::helper::validator::RequestValidator;

/// Checks if the current Linux process is running with root privileges (EUID == 0).
#[must_use]
pub fn is_current_process_elevated() -> bool {
    // SAFETY: `libc::geteuid()` takes no pointers and always succeeds returning the effective UID.
    unsafe { libc::geteuid() == 0 }
}

/// Linux native privileged helper adapter executing allowlisted service and firewall operations.
#[derive(Debug, Clone, Default)]
pub struct LinuxPrivilegedHelperAdapter {
    expected_session_token: Option<String>,
    validator: RequestValidator,
    service_manager: LinuxServiceManager,
    firewall_manager: LinuxFirewallManager,
    secret_manager: LinuxServiceSecretManager,
    hosts_manager: ManagedHostsManager,
}

impl LinuxPrivilegedHelperAdapter {
    /// Creates a new Linux privileged helper adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            expected_session_token: None,
            validator: RequestValidator::new(),
            service_manager: LinuxServiceManager::new(),
            firewall_manager: LinuxFirewallManager::new(),
            secret_manager: LinuxServiceSecretManager::new(),
            hosts_manager: ManagedHostsManager::new(),
        }
    }

    /// Creates an adapter with a custom base directory for service secrets (useful for testing).
    #[must_use]
    pub fn with_secret_base_dir(mut self, base_dir: std::path::PathBuf) -> Self {
        self.secret_manager = LinuxServiceSecretManager::with_base_dir(base_dir);
        self
    }

    /// Configures a custom hosts file path (used for isolated integration testing).
    #[must_use]
    pub fn with_hosts_path(mut self, hosts_path: std::path::PathBuf) -> Self {
        self.hosts_manager = ManagedHostsManager::with_path(hosts_path);
        self
    }

    /// Configures the expected session token for caller authorization.
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        let tok = token.into();
        self.validator = RequestValidator::with_session_token(tok.clone());
        self.expected_session_token = Some(tok);
        self
    }

    /// Returns the configured session token, if any.
    #[must_use]
    pub fn session_token(&self) -> Option<&str> {
        self.expected_session_token.as_deref()
    }
}

impl PrivilegedHelperPort for LinuxPrivilegedHelperAdapter {
    fn execute(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse, AppError> {
        // Step 1: Protocol version check
        if request.version != HELPER_PROTOCOL_VERSION {
            return Ok(PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::InvalidVersion,
                    format!(
                        "Unsupported protocol version {}: expected {HELPER_PROTOCOL_VERSION}",
                        request.version
                    ),
                ),
            ));
        }

        // Step 2: Caller token verification (fail closed when token is unset)
        let Some(expected_token) = &self.expected_session_token else {
            return Ok(PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::UnauthorizedCaller,
                    "Caller authorization failed: helper session token is not configured",
                ),
            ));
        };
        if !verify_session_token(expected_token, &request.caller.session_token) {
            return Ok(PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::UnauthorizedCaller,
                    "Caller authorization failed: invalid session token",
                ),
            ));
        }

        // Step 3: Independent fail-closed request validation
        if let Err(val_err) = self.validator.validate(request) {
            return Ok(PrivilegedResponse::failure(request.id, val_err));
        }

        // Step 4: Dispatch to appropriate subsystem
        let response = match &request.operation {
            PrivilegedOperation::ServiceControl {
                service_name,
                action,
            } => match self.service_manager.execute_action(service_name, *action) {
                Ok(outcome) => PrivilegedResponse::success(
                    request.id,
                    Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                    Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::ServiceInstall {
                service_name,
                display_name,
                binary_path,
                arguments,
                auto_start,
            } => match self.service_manager.install_service(
                service_name,
                display_name,
                binary_path,
                arguments,
                *auto_start,
            ) {
                Ok(outcome) => PrivilegedResponse::success(
                    request.id,
                    Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                    Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::ServiceUninstall { service_name } => {
                match self.service_manager.uninstall_service(service_name) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                        Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                    ),
                    Err(err) => PrivilegedResponse::failure(request.id, err),
                }
            }
            PrivilegedOperation::ProvisionBundledCaddy { .. }
            | PrivilegedOperation::RemoveManagedCaddyFiles => PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::DisallowedOperation,
                    "Bundled Caddy provisioning is currently supported on Windows only",
                ),
            ),
            PrivilegedOperation::FirewallApply {
                rule_id,
                display_name: _,
                direction,
                action,
                protocol,
                port,
                profile,
                profiles: _,
                remote_ips,
            } => match self.firewall_manager.apply_rule(
                rule_id, *direction, *action, *protocol, *port, *profile, remote_ips,
            ) {
                Ok(outcome) => PrivilegedResponse::success(
                    request.id,
                    Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                    Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::FirewallApplyBatch { rules } => {
                let mut outcomes = Vec::with_capacity(rules.len());
                let mut applied_snapshots = Vec::with_capacity(rules.len());
                for spec in rules {
                    match self.firewall_manager.apply_rule(
                        &spec.rule_id,
                        spec.direction,
                        spec.action,
                        spec.protocol,
                        spec.port,
                        spec.profile,
                        &spec.remote_ips,
                    ) {
                        Ok(outcome) => {
                            applied_snapshots
                                .push((spec.rule_id.clone(), outcome.before_state.clone()));
                            outcomes.push(outcome);
                        }
                        Err(err) => {
                            let attempted = !applied_snapshots.is_empty();
                            let mut rollback_ok = true;
                            for (rid, prev) in applied_snapshots.into_iter().rev() {
                                if !self.firewall_manager.restore_baseline(&rid, &prev) {
                                    rollback_ok = false;
                                }
                            }
                            let annotated = if attempted {
                                err.with_rollback(true, rollback_ok)
                            } else {
                                err
                            };
                            return Ok(PrivilegedResponse::failure(request.id, annotated));
                        }
                    }
                }
                PrivilegedResponse::success(
                    request.id,
                    None,
                    Some(serde_json::to_value(outcomes).unwrap_or_default()),
                )
            }
            PrivilegedOperation::FirewallRemove { rule_id } => {
                match self.firewall_manager.remove_rule(rule_id) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                        Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                    ),
                    Err(err) => PrivilegedResponse::failure(request.id, err),
                }
            }
            PrivilegedOperation::ServiceSecretDeliver {
                service_name,
                secret_id,
                env_var_name,
                payload,
            } => match self.secret_manager.deliver_secret(
                service_name,
                secret_id,
                env_var_name.as_deref(),
                payload,
            ) {
                Ok(snapshot) => PrivilegedResponse::success(
                    request.id,
                    None,
                    Some(serde_json::to_value(snapshot).unwrap_or_default()),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::ServiceSecretRevoke {
                service_name,
                secret_id,
            } => match self.secret_manager.revoke_secret(service_name, secret_id) {
                Ok(existed) => PrivilegedResponse::success(
                    request.id,
                    None,
                    Some(serde_json::json!({ "revoked": existed })),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::ServiceSecretQuery {
                service_name,
                secret_id,
            } => match self.secret_manager.query_secret(service_name, secret_id) {
                Ok(snapshot) => PrivilegedResponse::success(
                    request.id,
                    None,
                    Some(serde_json::to_value(snapshot).unwrap_or_default()),
                ),
                Err(err) => PrivilegedResponse::failure(request.id, err),
            },
            PrivilegedOperation::HostsEntryUpsert { domain } => {
                match self.hosts_manager.upsert_entry_direct(domain) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::to_value(outcome).unwrap_or_default()),
                    ),
                    Err(err) => {
                        PrivilegedResponse::failure(request.id, map_hosts_app_error(err))
                    }
                }
            }
            PrivilegedOperation::HostsEntryRemove { domain } => {
                match self.hosts_manager.remove_entry_direct(domain) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::to_value(outcome).unwrap_or_default()),
                    ),
                    Err(err) => {
                        PrivilegedResponse::failure(request.id, map_hosts_app_error(err))
                    }
                }
            }
        };

        Ok(response)
    }

    fn check_health(&self) -> Result<HelperHealth, AppError> {
        Ok(HelperHealth {
            protocol_version: HELPER_PROTOCOL_VERSION,
            is_elevated: is_current_process_elevated(),
            platform: PlatformKind::Linux,
        })
    }
}

fn map_hosts_app_error(err: AppError) -> HelperError {
    use locops_core::domain::app_error::ErrorCategory;
    let code = match err.category {
        ErrorCategory::Validation => HelperErrorCode::InvalidArguments,
        _ => HelperErrorCode::ExecutionFailed,
    };
    HelperError::new(code, err.message)
}
