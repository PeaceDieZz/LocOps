//! Windows native Privileged Helper adapter executing allowlisted operations.

use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::FirewallProfile;
use locops_core::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedOperation, PrivilegedRequest, PrivilegedResponse,
    HELPER_PROTOCOL_VERSION,
};
use locops_core::domain::platform::PlatformKind;
use locops_core::ports::{HelperHealth, PrivilegedHelperPort};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::firewall_manager::WindowsFirewallManager;
use super::secret_delivery::WindowsServiceSecretManager;
use super::service_manager::WindowsServiceManager;
use crate::dns::ManagedHostsManager;
use crate::helper::authorization::verify_session_token;
use crate::helper::validator::RequestValidator;

/// Checks if the current Windows process token has elevated administrative privileges.
#[must_use]
pub fn is_current_process_elevated() -> bool {
    // SAFETY: `OpenProcessToken`, `GetTokenInformation`, and `CloseHandle` use valid stack
    // pointers on the current process pseudo-handle, and the token handle is always closed.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut return_length: u32 = 0;
        let success = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_length,
        );

        CloseHandle(token);

        if success == 0 {
            return false;
        }

        elevation.TokenIsElevated != 0
    }
}

/// Windows native privileged helper adapter executing allowlisted service and firewall operations.
#[derive(Debug, Clone, Default)]
pub struct WindowsPrivilegedHelperAdapter {
    expected_session_token: Option<String>,
    validator: RequestValidator,
    service_manager: WindowsServiceManager,
    firewall_manager: WindowsFirewallManager,
    secret_manager: WindowsServiceSecretManager,
    hosts_manager: ManagedHostsManager,
}

impl WindowsPrivilegedHelperAdapter {
    /// Creates a new Windows privileged helper adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            expected_session_token: None,
            validator: RequestValidator::new(),
            service_manager: WindowsServiceManager::new(),
            firewall_manager: WindowsFirewallManager::new(),
            secret_manager: WindowsServiceSecretManager::new(),
            hosts_manager: ManagedHostsManager::new(),
        }
    }

    /// Creates an adapter with a custom base directory for service secrets (useful for testing).
    #[must_use]
    pub fn with_secret_base_dir(mut self, base_dir: std::path::PathBuf) -> Self {
        self.secret_manager = WindowsServiceSecretManager::with_base_dir(base_dir);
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

impl PrivilegedHelperPort for WindowsPrivilegedHelperAdapter {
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
            PrivilegedOperation::ProvisionBundledCaddy { auto_start } => {
                match self.service_manager.provision_bundled_caddy(*auto_start) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                        Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                    ),
                    Err(err) => PrivilegedResponse::failure(request.id, err),
                }
            }
            PrivilegedOperation::RemoveManagedCaddyFiles => {
                match self.service_manager.remove_managed_caddy_files() {
                    Ok(removed) => PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::json!({ "removed": removed })),
                    ),
                    Err(err) => PrivilegedResponse::failure(request.id, err),
                }
            }
            PrivilegedOperation::FirewallApply {
                rule_id,
                display_name,
                direction,
                action,
                protocol,
                port,
                profile,
                profiles,
                remote_ips,
            } => {
                let normalized = FirewallProfile::normalize_list(profiles, *profile);
                match self.firewall_manager.com_apply_rule_with_profiles(
                    rule_id,
                    Some(display_name.as_str()),
                    *direction,
                    *action,
                    *protocol,
                    *port,
                    &normalized,
                    remote_ips,
                ) {
                    Ok(outcome) => PrivilegedResponse::success(
                        request.id,
                        Some(serde_json::to_value(outcome.before_state).unwrap_or_default()),
                        Some(serde_json::to_value(outcome.after_state).unwrap_or_default()),
                    ),
                    Err(err) => PrivilegedResponse::failure(request.id, err),
                }
            }
            PrivilegedOperation::FirewallApplyBatch { rules } => {
                let mut outcomes = Vec::with_capacity(rules.len());
                let mut applied_snapshots = Vec::with_capacity(rules.len());
                for spec in rules {
                    let normalized = FirewallProfile::normalize_list(&spec.profiles, spec.profile);
                    match self.firewall_manager.com_apply_rule_with_profiles(
                        &spec.rule_id,
                        Some(spec.display_name.as_str()),
                        spec.direction,
                        spec.action,
                        spec.protocol,
                        spec.port,
                        &normalized,
                        &spec.remote_ips,
                    ) {
                        Ok(outcome) => {
                            applied_snapshots.push(outcome.before_state.clone());
                            outcomes.push(outcome);
                        }
                        Err(err) => {
                            let attempted = !applied_snapshots.is_empty();
                            let mut rollback_ok = true;
                            for prev in applied_snapshots.into_iter().rev() {
                                if !self
                                    .firewall_manager
                                    .restore_baseline(&prev.rule_name, &prev)
                                {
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
                match self.firewall_manager.com_remove_rule(rule_id) {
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
            platform: PlatformKind::Windows,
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
