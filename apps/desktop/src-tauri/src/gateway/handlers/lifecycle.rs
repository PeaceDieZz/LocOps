use std::path::PathBuf;

use locops_core::domain::{
    AppError, CaddyDiscoveryResult, CaddyLifecycleAssessment, CaddyLifecycleOutcome,
    GatewayCapabilities, GatewayConfigSnapshot, GatewayDiagnostics, GatewayProviderInfo,
    GatewayStatus, RollbackOutcome, Route, ServiceAction,
};
use locops_core::ports::{
    ApplyOutcome, GatewayProviderPort, PrivilegedHelperPort, SystemServiceDiscoveryPort,
    ValidationOutcome,
};
use locops_gateway::caddy::discovery::CaddyDiscoveryService;
use locops_gateway::caddy::lifecycle::CaddyLifecycleService;

/// Pure handler for retrieving gateway provider info.
#[must_use]
pub fn handle_get_info<P: GatewayProviderPort>(provider: &P) -> GatewayProviderInfo {
    provider.info()
}

/// Pure handler for retrieving gateway provider capabilities.
#[must_use]
pub fn handle_get_capabilities<P: GatewayProviderPort>(provider: &P) -> GatewayCapabilities {
    provider.capabilities()
}

/// Pure handler for inspecting live gateway operational status.
pub fn handle_get_status<P: GatewayProviderPort>(provider: &P) -> Result<GatewayStatus, AppError> {
    provider.inspect_status()
}

/// Pure handler for reading active gateway configuration snapshot.
pub fn handle_inspect_config<P: GatewayProviderPort>(
    provider: &P,
) -> Result<GatewayConfigSnapshot, AppError> {
    provider.inspect_active_config()
}

/// Pure handler for dry-run candidate route validation.
pub fn handle_validate_candidate<P: GatewayProviderPort>(
    provider: &P,
    routes: &[Route],
) -> Result<ValidationOutcome, AppError> {
    provider.validate_candidate(routes)
}

/// Pure handler for applying candidate route set atomically.
pub fn handle_apply_candidate<P: GatewayProviderPort>(
    provider: &P,
    routes: &[Route],
) -> Result<ApplyOutcome, AppError> {
    provider.apply_candidate(routes)
}

/// Pure handler for rolling back to a previous snapshot or last-known-good configuration.
pub fn handle_rollback<P: GatewayProviderPort>(
    provider: &P,
    snapshot_id: Option<&str>,
) -> Result<RollbackOutcome, AppError> {
    provider.rollback(snapshot_id)
}

/// Pure handler for collecting gateway diagnostic telemetry.
pub fn handle_get_diagnostics<P: GatewayProviderPort>(
    provider: &P,
) -> Result<GatewayDiagnostics, AppError> {
    provider.collect_diagnostics()
}

fn validate_optional_caddy_binary_path(raw: Option<&str>) -> Result<Option<PathBuf>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(clean) => {
            crate::settings::validate_caddy_binary_path(clean)?;
            Ok(Some(PathBuf::from(clean)))
        }
        None => Ok(None),
    }
}

/// Pure handler for running host Caddy discovery.
pub fn handle_caddy_discover(
    custom_binary_path: Option<&str>,
    custom_admin_endpoint: Option<&str>,
) -> Result<CaddyDiscoveryResult, AppError> {
    let service = CaddyDiscoveryService::new();
    let path = validate_optional_caddy_binary_path(custom_binary_path)?;
    Ok(service.discover(path.as_deref(), custom_admin_endpoint))
}

/// Pure handler for running host Caddy discovery backed by a platform service discovery port.
pub fn handle_caddy_discover_with_platform(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    custom_binary_path: Option<&str>,
    custom_admin_endpoint: Option<&str>,
) -> Result<CaddyDiscoveryResult, AppError> {
    let service = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let path = validate_optional_caddy_binary_path(custom_binary_path)?;
    Ok(service.discover(path.as_deref(), custom_admin_endpoint))
}

/// Pure handler for executing Caddy service lifecycle control actions.
pub fn handle_caddy_control(
    helper: &dyn PrivilegedHelperPort,
    action: ServiceAction,
    service_name: Option<&str>,
    custom_binary_path: Option<&std::path::Path>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let lifecycle = CaddyLifecycleService::new();
    lifecycle.execute_action(helper, action, service_name, custom_binary_path)
}

/// Pure handler for executing Caddy service lifecycle control actions backed by a platform port.
pub fn handle_caddy_control_with_platform(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: &dyn PrivilegedHelperPort,
    action: ServiceAction,
    service_name: Option<&str>,
    custom_binary_path: Option<&std::path::Path>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    handle_caddy_control_with_platform_and_token(
        service_discovery,
        helper,
        action,
        service_name,
        custom_binary_path,
        None,
    )
}

/// Pure handler for executing Caddy service lifecycle control actions with an explicit helper session token.
pub fn handle_caddy_control_with_platform_and_token(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: &dyn PrivilegedHelperPort,
    action: ServiceAction,
    service_name: Option<&str>,
    custom_binary_path: Option<&std::path::Path>,
    session_token: Option<&str>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let validated_path =
        validate_optional_caddy_binary_path(custom_binary_path.and_then(|p| p.to_str()))?;
    let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let mut lifecycle = CaddyLifecycleService::with_discovery(discovery);
    if let Some(token) = session_token {
        lifecycle = lifecycle.with_session_token(token);
    }
    lifecycle.execute_action(helper, action, service_name, validated_path.as_deref())
}

/// Pure handler for provisioning bundled Caddy and registering the `locops-caddy` service.
pub fn handle_caddy_install_service_with_platform_and_token(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: &dyn PrivilegedHelperPort,
    auto_start: bool,
    session_token: Option<&str>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let mut lifecycle = CaddyLifecycleService::with_discovery(discovery);
    if let Some(token) = session_token {
        lifecycle = lifecycle.with_session_token(token);
    }
    lifecycle.install_bundled_service(helper, auto_start)
}

/// Pure handler for uninstalling a Caddy service registration.
pub fn handle_caddy_uninstall_service_with_platform_and_token(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: &dyn PrivilegedHelperPort,
    service_name: Option<&str>,
    session_token: Option<&str>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let mut lifecycle = CaddyLifecycleService::with_discovery(discovery);
    if let Some(token) = session_token {
        lifecycle = lifecycle.with_session_token(token);
    }
    lifecycle.uninstall_service(helper, service_name)
}

/// Pure handler for removing LocOps-managed bundled Caddy directories cleanly.
pub fn handle_caddy_remove_bundled_files_with_platform_and_token(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: &dyn PrivilegedHelperPort,
    session_token: Option<&str>,
) -> Result<bool, AppError> {
    let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let mut lifecycle = CaddyLifecycleService::with_discovery(discovery);
    if let Some(token) = session_token {
        lifecycle = lifecycle.with_session_token(token);
    }
    lifecycle.remove_bundled_files(helper)
}

/// Pure handler for evaluating Caddy lifecycle readiness and recommendation.
#[must_use]
pub fn handle_caddy_assess(helper: Option<&dyn PrivilegedHelperPort>) -> CaddyLifecycleAssessment {
    let lifecycle = CaddyLifecycleService::new();
    lifecycle.assess(helper)
}

/// Pure handler for evaluating Caddy lifecycle readiness backed by a platform port.
#[must_use]
pub fn handle_caddy_assess_with_platform(
    service_discovery: std::sync::Arc<dyn SystemServiceDiscoveryPort>,
    helper: Option<&dyn PrivilegedHelperPort>,
) -> CaddyLifecycleAssessment {
    let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
    let lifecycle = CaddyLifecycleService::with_discovery(discovery);
    lifecycle.assess(helper)
}
