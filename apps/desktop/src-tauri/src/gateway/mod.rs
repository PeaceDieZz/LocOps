//! Gateway IPC command handlers and provider state management.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(not(test))]
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use locops_core::domain::backup::REDACTED_HEADER_PLACEHOLDER;
use locops_core::domain::config_history::{
    compute_config_diff, redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers,
    ConfigDiffMeta, ConfigDiffReport, ManagedStateSnapshot, RouteFirewallRuleSnapshot,
};
use locops_core::domain::{
    AdminApiStatus, AppError, CaddyConfigImportPreview, CaddyConfigInspection,
    CaddyConfigSourceFormat, CaddyDiscoveryResult, CaddyLifecycleAssessment, CaddyLifecycleOutcome,
    GatewayCapabilities, GatewayConfigSnapshot, GatewayDiagnostics, GatewayProviderInfo,
    GatewayStatus, HeaderDirection, RollbackOutcome, Route, RouteStatus, ServiceAction,
};
use locops_core::ports::{
    ApplyOutcome, DomainRepositoryPort, FirewallDiscoveryPort, FirewallManagerPort,
    GatewayProviderPort, PrivilegedHelperPort, ProjectRepositoryPort, RouteRepositoryPort,
    SecretStorePort, SystemServiceDiscoveryPort, ValidationOutcome,
};
#[cfg(not(test))]
use locops_gateway::caddy::config::ConfigConversionResult;
use locops_gateway::caddy::config::{
    compute_raw_payload_hash, compute_routes_state_hash, generate_caddy_json,
    redact_caddy_json_secrets,
};
use locops_gateway::caddy::discovery::CaddyDiscoveryService;
use locops_gateway::caddy::lifecycle::CaddyLifecycleService;
use locops_gateway::CaddyGatewayProvider;
use locops_storage::{
    GatewayConfigSnapshotEntry, GatewayConfigSnapshotSummary, GatewaySavedConfigEntry,
    SqliteStorage,
};

/// Outcome of rolling back Gateway + SQLite configuration to a persisted snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRollbackOutcome {
    pub restored: bool,
    pub restored_snapshot_id: String,
    pub restored_timestamp_epoch_s: u64,
    pub previous_snapshot_id: Option<String>,
    pub previous_timestamp_epoch_s: Option<u64>,
    pub restored_routes_count: usize,
    pub restored_projects_count: usize,
    pub active_routes_count: usize,
    pub caddy_applied: bool,
    pub firewall_restored_ports: Vec<u16>,
    pub firewall_warning: Option<String>,
    pub message: String,
}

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

/// Pure handler for inspecting active or candidate Caddyfile configuration.
pub fn handle_caddy_inspect_config(
    provider: &CaddyGatewayProvider,
    raw_caddyfile: Option<&str>,
) -> Result<CaddyConfigInspection, AppError> {
    provider.inspect_config_detailed(raw_caddyfile)
}

/// Storage-backed handler for inspecting active or candidate Caddyfile configuration
/// with custom TLS certificate path rendering and sensitive header redaction.
pub fn handle_caddy_inspect_config_with_storage(
    storage: Option<&SqliteStorage>,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    raw_caddyfile: Option<&str>,
) -> Result<CaddyConfigInspection, AppError> {
    if raw_caddyfile.is_some() {
        return provider.inspect_config_detailed(raw_caddyfile);
    }

    let active_routes: Vec<Route> = if let Some(db) = storage {
        db.route_repository()
            .list_all_routes()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.status == RouteStatus::Active)
            .collect()
    } else {
        Vec::new()
    };

    let custom_certs = if let Some(db) = storage {
        crate::routes::collect_custom_cert_map(
            db,
            &active_routes,
            secret_store,
            runtime_tls_dir,
            false,
        )
        .unwrap_or_default()
    } else {
        HashMap::new()
    };

    let inspection = provider.inspect_config_detailed_with_custom_certs(None, &custom_certs)?;

    // After app restart, provider in-memory active_snapshot may be empty even though SQLite holds
    // active managed routes. When Caddy returns JSON without external unmanaged directives, render
    // the redacted managed Caddyfile directly instead of displaying raw Caddy JSON.
    if inspection.format == CaddyConfigSourceFormat::Json
        && inspection.unmanaged_directives.is_empty()
        && !active_routes.is_empty()
    {
        let generated = provider.render_caddyfile_preview(&active_routes, &custom_certs);
        return provider.inspect_config_detailed(Some(&generated));
    }

    Ok(inspection)
}

/// Replaces `"[REDACTED]"` placeholders on parsed/saved route custom headers with real values from
/// `existing_routes` matched by `(domain, header_name, direction)`. Drops any unresolved `"[REDACTED]"`
/// headers so literal `"[REDACTED]"` is never persisted or sent to Caddy. Returns dropped count.
pub(crate) fn hydrate_redacted_route_headers(
    routes: &mut [Route],
    existing_routes: &[Route],
) -> usize {
    let mut existing_map: HashMap<(String, String, HeaderDirection), String> = HashMap::new();
    for existing in existing_routes {
        let domain_key = existing.domain.as_str().to_ascii_lowercase();
        for h in &existing.custom_headers {
            if h.value != REDACTED_HEADER_PLACEHOLDER {
                existing_map.insert(
                    (
                        domain_key.clone(),
                        h.name.trim().to_ascii_lowercase(),
                        h.direction,
                    ),
                    h.value.clone(),
                );
            }
        }
    }

    let mut dropped = 0usize;
    for route in routes {
        let domain_key = route.domain.as_str().to_ascii_lowercase();
        route.custom_headers.retain_mut(|h| {
            if h.value != REDACTED_HEADER_PLACEHOLDER {
                return true;
            }
            let lookup_key = (
                domain_key.clone(),
                h.name.trim().to_ascii_lowercase(),
                h.direction,
            );
            if let Some(real_val) = existing_map.get(&lookup_key) {
                h.value = real_val.clone();
                true
            } else {
                dropped += 1;
                false
            }
        });
    }
    dropped
}

fn extract_hosts_from_json_route_value(val: &serde_json::Value, out: &mut Vec<String>) {
    if let Some(matches) = val.get("match").and_then(|m| m.as_array()) {
        for m in matches {
            if let Some(hosts) = m.get("host").and_then(|h| h.as_array()) {
                for h in hosts.iter().filter_map(|v| v.as_str()) {
                    if !out.iter().any(|existing| existing.eq_ignore_ascii_case(h)) {
                        out.push(h.to_string());
                    }
                }
            }
        }
    }
    if let Some(handlers) = val.get("handle").and_then(|h| h.as_array()) {
        for h in handlers {
            if h.get("handler").and_then(|t| t.as_str()) == Some("subroute") {
                if let Some(sub) = h.get("routes").and_then(|r| r.as_array()) {
                    for s in sub {
                        extract_hosts_from_json_route_value(s, out);
                    }
                }
            }
        }
    }
}

fn extract_hosts_from_caddy_json(raw_json: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return hosts;
    };
    let Some(servers) = root
        .get("apps")
        .and_then(|a| a.get("http"))
        .and_then(|h| h.get("servers"))
        .and_then(|s| s.as_object())
    else {
        return hosts;
    };
    for srv_val in servers.values() {
        if let Some(routes) = srv_val.get("routes").and_then(|r| r.as_array()) {
            for r in routes {
                extract_hosts_from_json_route_value(r, &mut hosts);
            }
        }
    }
    hosts
}

/// Converts a Caddy configuration between `Caddyfile` and `JSON` formats, enriching
/// `Json -> Caddyfile` conversions with local custom certificate paths when storage is available.
pub fn handle_convert_config_format_with_storage(
    storage: Option<&SqliteStorage>,
    provider: &CaddyGatewayProvider,
    runtime_tls_dir: &Path,
    content: &str,
    from_format: CaddyConfigSourceFormat,
    to_format: CaddyConfigSourceFormat,
) -> Result<locops_gateway::caddy::config::ConfigConversionResult, AppError> {
    let hints = if from_format == CaddyConfigSourceFormat::Json
        && to_format == CaddyConfigSourceFormat::Caddyfile
    {
        if let Some(db) = storage {
            let hosts = extract_hosts_from_caddy_json(content);
            crate::routes::collect_domain_cert_hints_for_hosts(db, &hosts, runtime_tls_dir)
        } else {
            HashMap::new()
        }
    } else {
        HashMap::new()
    };
    provider.convert_config_format_with_cert_hints(content, from_format, to_format, &hints)
}

fn sanitize_raw_config_text(format: CaddyConfigSourceFormat, raw: &str) -> String {
    match format {
        CaddyConfigSourceFormat::Caddyfile => redact_caddyfile_sensitive_headers(raw),
        CaddyConfigSourceFormat::Json => {
            let mut val = match serde_json::from_str::<serde_json::Value>(raw) {
                Ok(v) => v,
                Err(_) => return redact_caddyfile_sensitive_headers(raw),
            };
            let _ = redact_caddy_json_http_headers(&mut val);
            let serialized = serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw.to_string());
            redact_caddy_json_secrets(&serialized)
        }
    }
}

/// Pure handler for generating a preview of an external configuration import.
pub fn handle_caddy_import_preview(
    provider: &CaddyGatewayProvider,
    content: &str,
    format: CaddyConfigSourceFormat,
) -> Result<CaddyConfigImportPreview, AppError> {
    provider.preview_import_config(content, format)
}

/// Pure handler for applying a reviewed configuration import preview.
pub fn handle_caddy_apply_import(
    provider: &CaddyGatewayProvider,
    preview: &CaddyConfigImportPreview,
) -> Result<ApplyOutcome, AppError> {
    provider.apply_import_preview(preview)
}

/// Pure handler for dry-run validating candidate routes against Caddy.
pub fn handle_caddy_validate_candidate(
    provider: &CaddyGatewayProvider,
    routes: &[Route],
) -> Result<ValidationOutcome, AppError> {
    provider.validate_candidate(routes)
}

/// Pure handler for applying candidate routes to Caddy.
pub fn handle_caddy_apply_candidate(
    provider: &CaddyGatewayProvider,
    routes: &[Route],
) -> Result<ApplyOutcome, AppError> {
    provider.apply_candidate(routes)
}

/// Pure handler for rolling back Caddy configuration to a previous snapshot.
pub fn handle_caddy_rollback(
    provider: &CaddyGatewayProvider,
    snapshot_id: Option<&str>,
) -> Result<RollbackOutcome, AppError> {
    provider.rollback(snapshot_id)
}

/// Builds a deterministic redacted [`ManagedStateSnapshot`] plus config hash and Caddyfile preview from live SQLite entities.
pub(crate) fn build_live_managed_state_with_firewall(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    firewall_rules: &[RouteFirewallRuleSnapshot],
) -> Result<(Vec<Route>, String, String, ManagedStateSnapshot, usize), AppError> {
    let projects = storage.project_repository().list_projects()?;
    let all_routes = storage.route_repository().list_all_routes()?;
    let domains = storage.domain_repository().list_all()?;
    let active_routes: Vec<Route> = all_routes
        .iter()
        .filter(|r| r.status == RouteStatus::Active)
        .cloned()
        .collect();
    let custom_certs = crate::routes::collect_custom_cert_map(
        storage,
        &active_routes,
        secret_store,
        runtime_tls_dir,
        false,
    )?;
    let caddyfile_preview = provider.render_caddyfile_preview(&active_routes, &custom_certs);
    let config_hash = compute_routes_state_hash(&all_routes);
    let (base_snapshot, redacted_count) =
        ManagedStateSnapshot::from_live_state(&projects, &all_routes, &domains, &caddyfile_preview);
    let state_snapshot = base_snapshot.with_firewall_rules(firewall_rules.to_vec());
    Ok((
        all_routes,
        caddyfile_preview,
        config_hash,
        state_snapshot,
        redacted_count,
    ))
}

pub(crate) fn build_live_managed_state(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
) -> Result<(Vec<Route>, String, String, ManagedStateSnapshot, usize), AppError> {
    build_live_managed_state_with_firewall(storage, provider, secret_store, runtime_tls_dir, &[])
}

/// Records the current SQLite managed state + rendered Caddyfile as a new snapshot if state changed.
pub(crate) fn record_storage_snapshot_with_firewall_if_changed(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    trigger_kind: &str,
    note: Option<&str>,
    firewall_rules: &[RouteFirewallRuleSnapshot],
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let snapshot_repo = storage.gateway_snapshot_repository();
    let (all_routes, _raw_caddyfile, config_hash, state_snapshot, _) =
        build_live_managed_state_with_firewall(
            storage,
            provider,
            secret_store,
            runtime_tls_dir,
            firewall_rules,
        )?;
    let redacted_caddyfile = &state_snapshot.caddyfile;

    // Avoid minting new versions on structural edits that did not change active Caddy config
    // (e.g., creating or editing an Inactive route while an active snapshot already exists).
    if trigger_kind == "route_change" {
        if let Some(active) = snapshot_repo.get_active_snapshot()? {
            if active.caddyfile_preview == *redacted_caddyfile {
                return Ok(active);
            }
        }
    }

    snapshot_repo
        .record_if_changed_with_state(
            &config_hash,
            &all_routes,
            redacted_caddyfile,
            Some(&state_snapshot),
            trigger_kind,
            None,
            note,
        )
        .map_err(Into::into)
}

pub(crate) fn record_storage_snapshot_if_changed(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    trigger_kind: &str,
    note: Option<&str>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    record_storage_snapshot_with_firewall_if_changed(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        trigger_kind,
        note,
        &[],
    )
}

/// Reactivates an existing matching snapshot on lightweight route toggles (`Active <-> Inactive`)
/// without creating noisy duplicate versions.
pub(crate) fn reactivate_snapshot_on_toggle(storage: &SqliteStorage) {
    if let Ok(all_routes) = storage.route_repository().list_all_routes() {
        let config_hash = compute_routes_state_hash(&all_routes);
        let _ = storage
            .gateway_snapshot_repository()
            .reactivate_matching_snapshot(&config_hash, all_routes.len());
    }
}

/// Pure handler for listing persisted Gateway configuration snapshot versions.
/// Seeds an initial `v1` snapshot automatically when history is empty.
pub fn handle_list_config_snapshots(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    limit: Option<usize>,
) -> Result<Vec<GatewayConfigSnapshotSummary>, AppError> {
    let snapshot_repo = storage.gateway_snapshot_repository();
    let max_items = limit.unwrap_or(50);
    let existing = snapshot_repo.list_snapshots(max_items)?;
    if existing.is_empty() {
        let route_repo = storage.route_repository();
        if !route_repo.list_all_routes()?.is_empty() {
            let _ = record_storage_snapshot_if_changed(
                storage,
                provider,
                secret_store,
                runtime_tls_dir,
                "initial",
                Some("Initial configuration baseline"),
            )?;
            return snapshot_repo.list_snapshots(max_items).map_err(Into::into);
        }
    }
    Ok(existing)
}

/// Pure handler for inspecting a single persisted Gateway configuration snapshot.
pub fn handle_get_config_snapshot(
    storage: &SqliteStorage,
    snapshot_id: &str,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let mut entry = storage
        .gateway_snapshot_repository()
        .get_snapshot(snapshot_id)?
        .ok_or_else(|| AppError::not_found(format!("Config snapshot '{snapshot_id}' not found")))?;
    entry.caddyfile_preview = redact_caddyfile_sensitive_headers(&entry.caddyfile_preview);
    Ok(entry)
}

/// Pure handler for rolling back both Caddy runtime configuration and SQLite projects/routes
/// to a saved snapshot, optionally creating a manual checkpoint and restoring route firewall rules.
pub fn handle_rollback_to_snapshot(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    snapshot_id: &str,
    create_checkpoint: bool,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let (outcome, _) = handle_rollback_to_snapshot_with_firewall::<
        locops_platform::NativeFirewallManager,
        locops_platform::NativeFirewallDiscovery,
    >(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        snapshot_id,
        create_checkpoint,
        None,
        false,
    )?;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
pub fn handle_rollback_to_snapshot_with_firewall<
    M: FirewallManagerPort,
    D: FirewallDiscoveryPort,
>(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    snapshot_id: &str,
    create_checkpoint: bool,
    firewall_service: Option<&locops_core::application::firewall_service::FirewallService<M, D>>,
    restore_firewall_rules: bool,
) -> Result<
    (
        SnapshotRollbackOutcome,
        Option<crate::firewall::RouteFirewallSyncOutcome>,
    ),
    AppError,
> {
    let snapshot_repo = storage.gateway_snapshot_repository();
    let mut target = snapshot_repo
        .get_snapshot(snapshot_id)?
        .ok_or_else(|| AppError::not_found(format!("Config snapshot '{snapshot_id}' not found")))?;

    let current_live_routes = storage.route_repository().list_all_routes()?;
    let _ = hydrate_redacted_route_headers(&mut target.routes, &current_live_routes);

    let active_target_routes: Vec<Route> = target
        .routes
        .iter()
        .filter(|r| r.status == RouteStatus::Active)
        .cloned()
        .collect();

    let validation = provider.validate_candidate(&active_target_routes)?;
    if !validation.is_valid {
        return Err(AppError::validation(format!(
            "Target snapshot #{} failed validation: {}",
            &target.config_hash[..target.config_hash.len().min(8)],
            validation.diagnostics.join("; ")
        )));
    }

    // Reuse existing history snapshot if live state is already captured; otherwise save a manual checkpoint when requested.
    let live_firewall_rules = firewall_service
        .map(|fw| crate::firewall::collect_all_route_firewall_snapshots_for_storage(fw, storage))
        .unwrap_or_default();
    let (all_routes, _raw_caddyfile, live_config_hash, state_snapshot, _) =
        build_live_managed_state_with_firewall(
            storage,
            provider,
            secret_store,
            runtime_tls_dir,
            &live_firewall_rules,
        )?;

    let existing_match = if let Some(active) = snapshot_repo
        .get_active_snapshot()?
        .filter(|s| s.config_hash == live_config_hash)
    {
        Some((active.id, active.timestamp_epoch_s))
    } else {
        snapshot_repo
            .list_snapshots(50)?
            .into_iter()
            .find(|s| s.config_hash == live_config_hash)
            .map(|s| (s.id, s.timestamp_epoch_s))
    };

    let previous_snapshot = if let Some(existing) = existing_match {
        Some(existing)
    } else if create_checkpoint {
        let saved = snapshot_repo.save_snapshot_with_state(
            &live_config_hash,
            &all_routes,
            &state_snapshot.caddyfile,
            Some(&state_snapshot),
            "manual",
            None,
            Some(&format!(
                "Checkpoint before restoring #{}",
                &target.config_hash[..target.config_hash.len().min(8)]
            )),
            false,
        )?;
        Some((saved.id, saved.timestamp_epoch_s))
    } else {
        None
    };

    let custom_cert_pems =
        crate::routes::collect_custom_cert_pems(storage, &active_target_routes, secret_store)?;

    let admin_reachable = matches!(
        provider.discover_caddy().admin_api_status,
        AdminApiStatus::Reachable { .. }
    );

    let mut caddy_applied = false;
    match provider.apply_candidate_with_custom_cert_pems(&active_target_routes, &custom_cert_pems) {
        Ok(outcome) if outcome.applied => {
            caddy_applied = true;
        }
        Ok(outcome) => {
            if admin_reachable {
                return Err(AppError::gateway(format!(
                    "Failed applying snapshot #{} to Caddy: {}",
                    &target.config_hash[..target.config_hash.len().min(8)],
                    outcome.message
                )));
            }
        }
        Err(err) => {
            if admin_reachable {
                return Err(err);
            }
        }
    }

    let snapshot_projects = target
        .state_snapshot
        .as_ref()
        .map(|s| s.projects.as_slice())
        .unwrap_or(&[]);
    let (restored_routes_count, restored_projects_count) =
        snapshot_repo.replace_state_for_rollback(&target.routes, snapshot_projects)?;
    let _ = snapshot_repo.set_active_snapshot(&target.id)?;

    let mut firewall_sync_outcome = None;
    let (firewall_restored_ports, firewall_warning) = if restore_firewall_rules {
        let target_fw_rules = target
            .state_snapshot
            .as_ref()
            .map(|s| s.route_firewall_rules.as_slice())
            .unwrap_or(&[]);
        if let (Some(fw), false) = (firewall_service, target_fw_rules.is_empty()) {
            let fw_out = crate::firewall::restore_missing_route_firewall_rules(fw, target_fw_rules);
            let ports = fw_out.synced_ports.clone();
            let warning = fw_out.warning.clone();
            firewall_sync_outcome = Some(fw_out);
            (ports, warning)
        } else {
            (Vec::new(), None)
        }
    } else {
        (Vec::new(), None)
    };

    let message = if caddy_applied {
        format!(
            "Restored configuration snapshot ({restored_routes_count} routes, {} active in Caddy)",
            active_target_routes.len()
        )
    } else {
        format!(
            "Restored configuration snapshot in database ({restored_routes_count} routes); Caddy will load this configuration when started"
        )
    };

    let (previous_snapshot_id, previous_timestamp_epoch_s) = match previous_snapshot {
        Some((id, ts)) if id != snapshot_id => (Some(id), Some(ts)),
        _ => (None, None),
    };
    Ok((
        SnapshotRollbackOutcome {
            restored: true,
            restored_snapshot_id: target.id,
            restored_timestamp_epoch_s: target.timestamp_epoch_s,
            previous_snapshot_id,
            previous_timestamp_epoch_s,
            restored_routes_count,
            restored_projects_count,
            active_routes_count: active_target_routes.len(),
            caddy_applied,
            firewall_restored_ports,
            firewall_warning,
            message,
        },
        firewall_sync_outcome,
    ))
}

/// Summary DTO for saved named Gateway configuration profiles with live active comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedConfigSummaryDto {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source_format: String,
    pub config_hash: String,
    pub routes_count: usize,
    pub active_routes_count: usize,
    pub has_preserved_directives: bool,
    pub is_matching_active: bool,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
}

fn compute_custom_payload_hash(routes: &[Route], source_format: &str, raw_content: &str) -> String {
    let raw_digest = compute_raw_payload_hash(source_format, raw_content);
    let routes_digest = compute_routes_state_hash(routes);
    if source_format == "json" {
        format!("json:{raw_digest}")
    } else {
        routes_digest
    }
}

/// Pure handler for listing all named saved Gateway configuration profiles.
pub fn handle_list_saved_configs(
    storage: &SqliteStorage,
) -> Result<Vec<SavedConfigSummaryDto>, AppError> {
    let all_routes = storage.route_repository().list_all_routes()?;
    let active_routes_hash = compute_routes_state_hash(&all_routes);
    let active_snap_hash = storage
        .gateway_snapshot_repository()
        .get_active_snapshot()?
        .map(|s| s.config_hash);

    let items = storage.gateway_saved_config_repository().list_configs()?;
    Ok(items
        .into_iter()
        .map(|item| {
            let is_matching_active = item.config_hash == active_routes_hash
                || active_snap_hash
                    .as_deref()
                    .is_some_and(|h| h == item.config_hash);
            SavedConfigSummaryDto {
                id: item.id,
                name: item.name,
                description: item.description,
                source_format: item.source_format,
                config_hash: item.config_hash,
                routes_count: item.routes_count,
                active_routes_count: item.active_routes_count,
                has_preserved_directives: item.has_preserved_directives,
                is_matching_active,
                created_at_epoch_s: item.created_at_epoch_s,
                updated_at_epoch_s: item.updated_at_epoch_s,
            }
        })
        .collect())
}

/// Pure handler for reading a complete named saved configuration profile.
pub fn handle_get_saved_config(
    storage: &SqliteStorage,
    config_id: &str,
) -> Result<GatewaySavedConfigEntry, AppError> {
    storage
        .gateway_saved_config_repository()
        .get_config(config_id)?
        .ok_or_else(|| AppError::not_found(format!("Saved configuration '{config_id}' not found")))
}

/// Pure handler for saving either current active configuration or custom pasted Caddyfile/JSON.
#[allow(clippy::too_many_arguments)]
pub fn handle_save_gateway_config(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    name: &str,
    description: Option<&str>,
    source_kind: &str,
    source_format: &str,
    raw_content: Option<&str>,
) -> Result<GatewaySavedConfigEntry, AppError> {
    let fmt = match source_format.trim().to_ascii_lowercase().as_str() {
        "json" => CaddyConfigSourceFormat::Json,
        "caddyfile" => CaddyConfigSourceFormat::Caddyfile,
        other => {
            return Err(AppError::validation(format!(
                "Unsupported configuration format '{other}'; expected 'caddyfile' or 'json'"
            )));
        }
    };

    if source_kind.eq_ignore_ascii_case("current") {
        let all_routes = storage.route_repository().list_all_routes()?;
        let active_routes: Vec<Route> = all_routes
            .iter()
            .filter(|r| r.status == RouteStatus::Active)
            .cloned()
            .collect();
        let custom_certs = crate::routes::collect_custom_cert_map(
            storage,
            &active_routes,
            secret_store,
            runtime_tls_dir,
            false,
        )?;
        let raw_content = match fmt {
            CaddyConfigSourceFormat::Caddyfile => {
                provider.render_caddyfile_preview(&active_routes, &custom_certs)
            }
            CaddyConfigSourceFormat::Json => generate_caddy_json(&active_routes, &custom_certs),
        };
        let sanitized_content = sanitize_raw_config_text(fmt, &raw_content);
        let config_hash = compute_routes_state_hash(&all_routes);
        return storage
            .gateway_saved_config_repository()
            .save_config(
                None,
                name,
                description,
                if fmt == CaddyConfigSourceFormat::Json {
                    "json"
                } else {
                    "caddyfile"
                },
                &sanitized_content,
                &all_routes,
                &[],
                &config_hash,
            )
            .map_err(Into::into);
    }

    let raw = raw_content.unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(AppError::validation(
            "Custom configuration content cannot be empty",
        ));
    }

    let preview = provider.preview_import_config(raw, fmt)?;
    if !preview.validation.is_valid {
        return Err(AppError::validation(format!(
            "Configuration validation failed: {}",
            preview.validation.diagnostics.join("; ")
        )));
    }

    let existing_routes = storage.route_repository().list_all_routes()?;
    let mut routes = preview.imported_routes;
    for r in &mut routes {
        r.status = RouteStatus::Active;
    }
    let _ = hydrate_redacted_route_headers(&mut routes, &existing_routes);

    let sanitized_raw = sanitize_raw_config_text(fmt, raw);
    let fmt_str = if fmt == CaddyConfigSourceFormat::Json {
        "json"
    } else {
        "caddyfile"
    };
    let hash = compute_custom_payload_hash(&routes, fmt_str, &sanitized_raw);

    storage
        .gateway_saved_config_repository()
        .save_config(
            None,
            name,
            description,
            fmt_str,
            &sanitized_raw,
            &routes,
            &preview.preserved_directives,
            &hash,
        )
        .map_err(Into::into)
}

fn hydrate_json_route_headers(
    route_val: &mut serde_json::Value,
    parent_hosts: &[String],
    header_lookup: &HashMap<(String, String, HeaderDirection), String>,
) {
    let mut hosts = parent_hosts.to_vec();
    if let Some(matches) = route_val.get("match").and_then(|m| m.as_array()) {
        for m in matches {
            if let Some(host_arr) = m.get("host").and_then(|h| h.as_array()) {
                for h in host_arr.iter().filter_map(|v| v.as_str()) {
                    let lower = h.to_ascii_lowercase();
                    if !hosts.contains(&lower) {
                        hosts.push(lower);
                    }
                }
            }
        }
    }

    let Some(handlers) = route_val.get_mut("handle").and_then(|h| h.as_array_mut()) else {
        return;
    };
    for h in handlers {
        if h.get("handler").and_then(|t| t.as_str()) == Some("subroute") {
            if let Some(sub_routes) = h.get_mut("routes").and_then(|r| r.as_array_mut()) {
                for sub in sub_routes {
                    hydrate_json_route_headers(sub, &hosts, header_lookup);
                }
            }
            continue;
        }
        if let Some(headers_obj) = h.get_mut("headers").and_then(|v| v.as_object_mut()) {
            for (dir_key, direction) in [
                ("request", HeaderDirection::Request),
                ("response", HeaderDirection::Response),
            ] {
                let Some(dir_obj) = headers_obj.get_mut(dir_key).and_then(|v| v.as_object_mut())
                else {
                    continue;
                };
                for op_key in ["set", "add"] {
                    let Some(op_obj) = dir_obj.get_mut(op_key).and_then(|v| v.as_object_mut())
                    else {
                        continue;
                    };
                    let mut remove_keys = Vec::new();
                    for (name, val) in op_obj.iter_mut() {
                        let name_lower = name.trim().to_ascii_lowercase();
                        let replacement = hosts.iter().find_map(|host| {
                            header_lookup.get(&(host.clone(), name_lower.clone(), direction))
                        });
                        let is_redacted = match val {
                            serde_json::Value::String(s) => s == REDACTED_HEADER_PLACEHOLDER,
                            serde_json::Value::Array(arr) => arr
                                .iter()
                                .any(|v| v.as_str() == Some(REDACTED_HEADER_PLACEHOLDER)),
                            _ => false,
                        };
                        if is_redacted {
                            if let Some(real_val) = replacement {
                                *val = match val {
                                    serde_json::Value::Array(_) => {
                                        serde_json::json!([real_val.clone()])
                                    }
                                    _ => serde_json::Value::String(real_val.clone()),
                                };
                            } else {
                                remove_keys.push(name.clone());
                            }
                        }
                    }
                    for k in remove_keys {
                        op_obj.remove(&k);
                    }
                }
            }
        }
    }
}

fn prepare_raw_json_for_apply(
    storage: &SqliteStorage,
    raw_json: &str,
    active_target_routes: &[Route],
    custom_cert_pems: &HashMap<String, locops_gateway::CustomTlsPemPair>,
    runtime_tls_dir: &Path,
) -> Result<Zeroizing<String>, AppError> {
    use locops_core::domain::CertificateSource;
    use locops_core::ports::CertificateRepositoryPort;

    let mut root: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;

    // 1. Hydrate any [REDACTED] headers from target routes and guard against literal [REDACTED]
    let mut header_lookup: HashMap<(String, String, HeaderDirection), String> = HashMap::new();
    for route in active_target_routes {
        let domain_lower = route.domain.as_str().to_ascii_lowercase();
        for h in &route.custom_headers {
            if h.value != REDACTED_HEADER_PLACEHOLDER {
                header_lookup.insert(
                    (
                        domain_lower.clone(),
                        h.name.trim().to_ascii_lowercase(),
                        h.direction,
                    ),
                    h.value.clone(),
                );
            }
        }
    }
    if let Some(servers) = root
        .get_mut("apps")
        .and_then(|a| a.get_mut("http"))
        .and_then(|h| h.get_mut("servers"))
        .and_then(|s| s.as_object_mut())
    {
        for srv_val in servers.values_mut() {
            if let Some(routes_arr) = srv_val.get_mut("routes").and_then(|r| r.as_array_mut()) {
                for route_val in routes_arr {
                    hydrate_json_route_headers(route_val, &[], &header_lookup);
                }
            }
        }
    }

    // 2. Replace non-materialized LocOps `load_files` and redacted `load_pem` entries with live `load_pem`
    if !custom_cert_pems.is_empty() {
        let managed_cert_paths: std::collections::HashSet<String> = storage
            .certificate_repository()
            .list_all()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.source == CertificateSource::CustomImported)
            .filter_map(|c| c.cert_path)
            .map(|p| p.replace('\\', "/").to_ascii_lowercase())
            .collect();
        let runtime_dir_norm = runtime_tls_dir
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();

        if let Some(certs_obj) = root
            .get_mut("apps")
            .and_then(|a| a.get_mut("tls"))
            .and_then(|t| t.get_mut("certificates"))
            .and_then(|c| c.as_object_mut())
        {
            if let Some(load_files) = certs_obj
                .get_mut("load_files")
                .and_then(|v| v.as_array_mut())
            {
                load_files.retain(|entry| {
                    let cert_str = entry
                        .get("certificate")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .replace('\\', "/")
                        .to_ascii_lowercase();
                    let key_str = entry
                        .get("key")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .replace('\\', "/")
                        .to_ascii_lowercase();
                    !(managed_cert_paths.contains(&cert_str)
                        || (!runtime_dir_norm.is_empty() && key_str.starts_with(&runtime_dir_norm)))
                });
                if load_files.is_empty() {
                    certs_obj.remove("load_files");
                }
            }

            let mut existing_pem_entries: Vec<serde_json::Value> = certs_obj
                .get("load_pem")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|entry| {
                    entry.get("key").and_then(|v| v.as_str()) != Some(REDACTED_HEADER_PLACEHOLDER)
                })
                .collect();

            let mut seen_pems: std::collections::HashSet<(String, String)> = existing_pem_entries
                .iter()
                .filter_map(|e| {
                    Some((
                        e.get("certificate")?.as_str()?.to_string(),
                        e.get("key")?.as_str()?.to_string(),
                    ))
                })
                .collect();

            let mut sorted_routes: Vec<&Route> = active_target_routes.iter().collect();
            sorted_routes.sort_by(|a, b| a.domain.as_str().cmp(b.domain.as_str()));
            for r in sorted_routes {
                if let Some(pair) = custom_cert_pems.get(r.domain.as_str()) {
                    if seen_pems.insert((pair.cert_pem.clone(), pair.key_pem.clone())) {
                        existing_pem_entries.push(serde_json::json!({
                            "certificate": pair.cert_pem,
                            "key": pair.key_pem,
                        }));
                    }
                }
            }

            if !existing_pem_entries.is_empty() {
                certs_obj.insert(
                    "load_pem".to_string(),
                    serde_json::Value::Array(existing_pem_entries),
                );
            }
        }
    }

    serde_json::to_string(&root)
        .map(Zeroizing::new)
        .map_err(|e| AppError::internal(format!("Failed serializing Caddy JSON payload: {e}")))
}

/// Pure handler for applying a named saved configuration profile atomically with Undo snapshot safety.
pub fn handle_apply_saved_config(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    config_id: &str,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let target = handle_get_saved_config(storage, config_id)?;

    let previous = record_storage_snapshot_if_changed(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        "manual",
        Some(&format!("Saved before applying profile '{}'", target.name)),
    )?;

    let existing_routes = storage.route_repository().list_all_routes()?;
    let mut target_routes = target.routes.clone();
    let _ = hydrate_redacted_route_headers(&mut target_routes, &existing_routes);

    let active_target_routes: Vec<Route> = target_routes
        .iter()
        .filter(|r| r.status == RouteStatus::Active)
        .cloned()
        .collect();

    let fmt = if target.source_format.eq_ignore_ascii_case("json") {
        CaddyConfigSourceFormat::Json
    } else {
        CaddyConfigSourceFormat::Caddyfile
    };

    if !active_target_routes.is_empty() {
        let validation = provider.validate_candidate(&active_target_routes)?;
        if !validation.is_valid {
            return Err(AppError::validation(format!(
                "Saved configuration '{}' failed validation: {}",
                target.name,
                validation.diagnostics.join("; ")
            )));
        }
    }

    let custom_cert_pems =
        crate::routes::collect_custom_cert_pems(storage, &active_target_routes, secret_store)?;

    let admin_reachable = matches!(
        provider.discover_caddy().admin_api_status,
        AdminApiStatus::Reachable { .. }
    );

    let mut caddy_applied = false;
    if fmt == CaddyConfigSourceFormat::Json {
        let prepared = prepare_raw_json_for_apply(
            storage,
            &target.raw_content,
            &active_target_routes,
            &custom_cert_pems,
            runtime_tls_dir,
        )?;
        match provider.apply_raw_config_payload(prepared.as_str(), fmt) {
            Ok(()) => {
                caddy_applied = true;
            }
            Err(err) => {
                if admin_reachable
                    || matches!(
                        err.category,
                        locops_core::domain::app_error::ErrorCategory::Validation
                    )
                {
                    return Err(err);
                }
            }
        }
    } else if !target.preserved_directives.is_empty() {
        let preview = CaddyConfigImportPreview {
            source_format: fmt,
            total_routes_found: active_target_routes.len(),
            imported_routes: active_target_routes.clone(),
            preserved_directives: target.preserved_directives.clone(),
            unsupported_directives: Vec::new(),
            validation: ValidationOutcome::success(),
            candidate_hash: target.config_hash.clone(),
        };
        match provider.apply_import_preview_with_custom_cert_pems(&preview, &custom_cert_pems) {
            Ok(outcome) if outcome.applied => {
                caddy_applied = true;
            }
            Ok(outcome) => {
                if admin_reachable {
                    return Err(AppError::gateway(format!(
                        "Failed applying saved configuration '{}' to Caddy: {}",
                        target.name, outcome.message
                    )));
                }
            }
            Err(err) => {
                if admin_reachable {
                    return Err(err);
                }
            }
        }
    } else {
        match provider
            .apply_candidate_with_custom_cert_pems(&active_target_routes, &custom_cert_pems)
        {
            Ok(outcome) if outcome.applied => {
                caddy_applied = true;
            }
            Ok(outcome) => {
                if admin_reachable {
                    return Err(AppError::gateway(format!(
                        "Failed applying saved configuration '{}' to Caddy: {}",
                        target.name, outcome.message
                    )));
                }
            }
            Err(err) => {
                if admin_reachable {
                    return Err(err);
                }
            }
        }
    }

    let snapshot_repo = storage.gateway_snapshot_repository();
    let restored_routes_count = snapshot_repo.replace_routes_for_rollback(&target_routes)?;
    let applied_snap = record_storage_snapshot_if_changed(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        "apply",
        Some(&format!("Applied saved configuration '{}'", target.name)),
    )?;

    let message = if caddy_applied {
        format!(
            "Applied saved configuration '{}' ({restored_routes_count} routes)",
            target.name
        )
    } else {
        format!(
            "Saved configuration '{}' restored in database ({restored_routes_count} routes); Caddy will apply when started",
            target.name
        )
    };

    let has_previous = previous.id != applied_snap.id;
    Ok(SnapshotRollbackOutcome {
        restored: true,
        restored_snapshot_id: applied_snap.id,
        restored_timestamp_epoch_s: applied_snap.timestamp_epoch_s,
        previous_snapshot_id: if has_previous {
            Some(previous.id)
        } else {
            None
        },
        previous_timestamp_epoch_s: if has_previous {
            Some(previous.timestamp_epoch_s)
        } else {
            None
        },
        restored_routes_count,
        restored_projects_count: 0,
        active_routes_count: active_target_routes.len(),
        caddy_applied,
        firewall_restored_ports: Vec::new(),
        firewall_warning: None,
        message,
    })
}

/// Pure handler for deleting a named saved configuration profile.
pub fn handle_delete_saved_config(
    storage: &SqliteStorage,
    config_id: &str,
) -> Result<bool, AppError> {
    storage
        .gateway_saved_config_repository()
        .delete_config(config_id)
        .map_err(Into::into)
}

/// Pure handler for deleting a non-active historical snapshot entry.
pub fn handle_delete_config_snapshot(
    storage: &SqliteStorage,
    snapshot_id: &str,
) -> Result<bool, AppError> {
    storage
        .gateway_snapshot_repository()
        .delete_snapshot(snapshot_id)
        .map_err(Into::into)
}

fn sanitize_optional_snapshot_text(
    raw: Option<&str>,
    max_chars: usize,
    field: &str,
    allow_newlines: bool,
) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let has_forbidden_control = trimmed.chars().any(|c| {
        if allow_newlines {
            c.is_control() && c != '\n' && c != '\r' && c != '\t'
        } else {
            c.is_control()
        }
    });
    if has_forbidden_control {
        return Err(AppError::validation(format!(
            "Snapshot {field} contains invalid control characters"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(AppError::validation(format!(
            "Snapshot {field} exceeds maximum length of {max_chars} characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

/// Pure handler for creating a manual labeled configuration checkpoint with optional firewall rules.
pub fn handle_create_config_checkpoint_with_firewall(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    label: Option<&str>,
    note: Option<&str>,
    firewall_rules: &[RouteFirewallRuleSnapshot],
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let clean_label = sanitize_optional_snapshot_text(label, 80, "label", false)?;
    let clean_note = sanitize_optional_snapshot_text(note, 280, "note", true)?;

    let (all_routes, _raw_caddyfile, config_hash, state_snapshot, _) =
        build_live_managed_state_with_firewall(
            storage,
            provider,
            secret_store,
            runtime_tls_dir,
            firewall_rules,
        )?;

    storage
        .gateway_snapshot_repository()
        .save_snapshot_with_state(
            &config_hash,
            &all_routes,
            &state_snapshot.caddyfile,
            Some(&state_snapshot),
            "manual",
            clean_label.as_deref(),
            clean_note.as_deref(),
            true,
        )
        .map_err(Into::into)
}

/// Pure handler for creating a manual labeled configuration checkpoint from live managed state.
pub fn handle_create_config_checkpoint(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    label: Option<&str>,
    note: Option<&str>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    handle_create_config_checkpoint_with_firewall(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        label,
        note,
        &[],
    )
}

struct ResolvedDiffEndpoint {
    snapshot: ManagedStateSnapshot,
    label: String,
    hash: String,
    timestamp_epoch_s: Option<u64>,
    redacted_headers_count: usize,
}

fn resolve_diff_endpoint(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    snapshot_id: Option<&str>,
) -> Result<ResolvedDiffEndpoint, AppError> {
    match snapshot_id.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            let (_, _, config_hash, state_snapshot, redacted_headers_count) =
                build_live_managed_state(storage, provider, secret_store, runtime_tls_dir)?;
            Ok(ResolvedDiffEndpoint {
                snapshot: state_snapshot,
                label: "live".to_string(),
                hash: config_hash,
                timestamp_epoch_s: None,
                redacted_headers_count,
            })
        }
        Some(id) => {
            let entry = handle_get_config_snapshot(storage, id)?;
            let short_hash = &entry.config_hash[..entry.config_hash.len().min(8)];
            let label = entry
                .label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("#{short_hash}"));
            let (snapshot, redacted_headers_count) = if let Some(full) = entry.state_snapshot {
                let redacted_count = full
                    .routes
                    .iter()
                    .flat_map(|r| r.custom_headers.iter())
                    .filter(|(_, v)| v == "[REDACTED]")
                    .count();
                (full, redacted_count)
            } else {
                ManagedStateSnapshot::from_routes_only(&entry.routes, &entry.caddyfile_preview)
            };
            Ok(ResolvedDiffEndpoint {
                snapshot,
                label,
                hash: entry.config_hash,
                timestamp_epoch_s: Some(entry.timestamp_epoch_s),
                redacted_headers_count,
            })
        }
    }
}

/// Pure handler computing a deterministic structural and Caddyfile diff between two configuration
/// states (either snapshot IDs or `None` for the live current configuration).
pub fn handle_diff_config_snapshots(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    base_snapshot_id: Option<&str>,
    target_snapshot_id: Option<&str>,
) -> Result<ConfigDiffReport, AppError> {
    let base = resolve_diff_endpoint(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        base_snapshot_id,
    )?;
    let target = resolve_diff_endpoint(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        target_snapshot_id,
    )?;

    let meta = ConfigDiffMeta {
        base_label: base.label,
        target_label: target.label,
        base_hash: base.hash,
        target_hash: target.hash,
        base_timestamp_epoch_s: base.timestamp_epoch_s,
        target_timestamp_epoch_s: target.timestamp_epoch_s,
    };

    Ok(compute_config_diff(
        &base.snapshot,
        &target.snapshot,
        meta,
        base.redacted_headers_count + target.redacted_headers_count,
    ))
}

/// Pure handler for updating label and note metadata on an existing configuration snapshot.
pub fn handle_update_snapshot_metadata(
    storage: &SqliteStorage,
    snapshot_id: &str,
    label: Option<&str>,
    note: Option<&str>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let clean_label = sanitize_optional_snapshot_text(label, 80, "label", false)?;
    let clean_note = sanitize_optional_snapshot_text(note, 280, "note", true)?;

    storage
        .gateway_snapshot_repository()
        .update_snapshot_metadata(snapshot_id, clean_label.as_deref(), clean_note.as_deref())?
        .ok_or_else(|| AppError::not_found(format!("Config snapshot '{snapshot_id}' not found")))
}

// --- Tauri IPC Commands (backed by real CaddyGatewayProvider) ---

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_get_info(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayProviderInfo, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || Ok(handle_get_info(provider.as_ref())))
        .await
        .map_err(|e| AppError::internal(format!("Gateway info task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub fn gateway_get_capabilities(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayCapabilities, AppError> {
    Ok(handle_get_capabilities(provider.inner().as_ref()))
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_get_status(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayStatus, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_get_status(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway status task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_inspect_config(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayConfigSnapshot, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_inspect_config(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway inspect task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_validate_candidate(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ValidationOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_validate_candidate(provider.as_ref(), &routes)
    })
    .await
    .map_err(|e| AppError::internal(format!("Gateway validate task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_apply_candidate(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_apply_candidate(provider.as_ref(), &routes))
        .await
        .map_err(|e| AppError::internal(format!("Gateway apply task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_rollback(
    snapshot_id: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<RollbackOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_rollback(provider.as_ref(), snapshot_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Gateway rollback task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_get_diagnostics(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayDiagnostics, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_get_diagnostics(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway diagnostics task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_discover(
    custom_binary_path: Option<String>,
    custom_admin_endpoint: Option<String>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyDiscoveryResult, AppError> {
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_discover_with_platform(
            platform,
            custom_binary_path.as_deref(),
            custom_admin_endpoint.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Discovery task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_select_binary() -> Result<Option<String>, AppError> {
    let dialog = rfd::AsyncFileDialog::new().set_title("Select Caddy Executable");
    #[cfg(target_os = "windows")]
    let dialog = dialog.add_filter("Executable", &["exe"]);
    let file = dialog.pick_file().await;
    Ok(file.map(|f| f.path().to_string_lossy().to_string()))
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_start(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Start,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_stop(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Stop,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_restart(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Restart,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_enable(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Enable,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_disable(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Disable,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_install_service(
    auto_start: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    let start_immediately = auto_start.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        handle_caddy_install_service_with_platform_and_token(
            platform,
            &helper,
            start_immediately,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Install service task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_uninstall_service(
    service_name: Option<String>,
    remove_bundled_files: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    let should_remove_files = remove_bundled_files.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        let mut outcome = handle_caddy_uninstall_service_with_platform_and_token(
            platform.clone(),
            &helper,
            service_name.as_deref(),
            token.as_deref(),
        )?;
        if outcome.success && should_remove_files {
            handle_caddy_remove_bundled_files_with_platform_and_token(
                platform.clone(),
                &helper,
                token.as_deref(),
            )?;
            let discovery = CaddyDiscoveryService::with_service_discovery(platform);
            outcome.discovery = discovery.discover(None, None);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Uninstall service task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_remove_bundled_files(
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<bool, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        handle_caddy_remove_bundled_files_with_platform_and_token(
            platform,
            &helper,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Remove bundled files task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_download_bundled(
    install_service: Option<bool>,
    auto_start: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyDiscoveryResult, AppError> {
    #[cfg(target_os = "windows")]
    {
        let helper = helper.inner().clone();
        let platform = Arc::new(platform.inner().clone());
        let register_service = install_service.unwrap_or(false);
        let start_immediately = auto_start.unwrap_or(true);
        tauri::async_runtime::spawn_blocking(move || {
            locops_platform::windows::download_and_stage_bundled_caddy()
                .map_err(|e| AppError::platform(e.message))?;
            if register_service {
                let token = helper.session_token().map(str::to_string);
                let outcome = handle_caddy_install_service_with_platform_and_token(
                    platform.clone(),
                    &helper,
                    start_immediately,
                    token.as_deref(),
                )?;
                if !outcome.success {
                    return Err(AppError::gateway(outcome.message));
                }
            }
            let discovery = CaddyDiscoveryService::with_service_discovery(platform);
            Ok(discovery.discover(None, None))
        })
        .await
        .map_err(|e| AppError::internal(format!("Download bundled Caddy task failed: {e}")))?
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (install_service, auto_start, helper, platform);
        Err(AppError::platform(
            "In-app bundled Caddy download is currently supported on Windows only",
        ))
    }
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_assess_lifecycle(
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleAssessment, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        Ok(handle_caddy_assess_with_platform(platform, Some(&helper)))
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle assessment task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_inspect_config(
    raw_caddyfile: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<CaddyConfigInspection, AppError> {
    let provider = provider.inner().clone();
    let storage_opt = storage.require_ready().ok();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_inspect_config_with_storage(
            storage_opt.as_ref(),
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            raw_caddyfile.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Inspect config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_import_preview(
    content: String,
    format: CaddyConfigSourceFormat,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<CaddyConfigImportPreview, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_import_preview(provider.as_ref(), &content, format)
    })
    .await
    .map_err(|e| AppError::internal(format!("Import preview task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_apply_import(
    mut preview: CaddyConfigImportPreview,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    let storage = storage.require_ready()?;
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        use locops_core::ports::{
            DomainRepositoryPort, ProjectRepositoryPort, RouteRepositoryPort,
        };

        let existing_routes = storage.route_repository().list_all_routes()?;
        let _ = hydrate_redacted_route_headers(&mut preview.imported_routes, &existing_routes);
        for route in &mut preview.imported_routes {
            route.status = RouteStatus::Active;
        }
        let custom_cert_pems = crate::routes::collect_custom_cert_pems(
            &storage,
            &preview.imported_routes,
            secret_store.as_ref(),
        )?;

        let outcome =
            provider.apply_import_preview_with_custom_cert_pems(&preview, &custom_cert_pems)?;
        if outcome.applied {
            let route_repo = storage.route_repository();
            let domain_repo = storage.domain_repository();
            let project_repo = storage.project_repository();

            let projects = project_repo.list_projects()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let target_project_id = if let Some(p) = projects.first() {
                p.id
            } else {
                let default_proj = locops_core::domain::Project::new("Imported Routes", None, now)?;
                project_repo.save_project(&default_proj)?;
                default_proj.id
            };

            for mut route in preview.imported_routes {
                route.project_id = target_project_id;
                route.status = RouteStatus::Active;
                route_repo.save_route(&route)?;

                let domain_entry = locops_core::domain::DomainRegistryEntry::new(
                    route.domain.clone(),
                    None,
                    Some(route.id),
                    Some(route.project_id),
                    Some("Imported from Caddy config".to_string()),
                    now,
                );
                domain_repo.save(&domain_entry)?;
            }

            let _ = record_storage_snapshot_if_changed(
                &storage,
                provider.as_ref(),
                secret_store.as_ref(),
                &runtime_tls_dir,
                "import",
                Some("Imported Caddy configuration"),
            );
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply import task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_validate_config(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ValidationOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_validate_candidate(provider.as_ref(), &routes)
    })
    .await
    .map_err(|e| AppError::internal(format!("Validate config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_apply_config(
    mut routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    let storage = storage.require_ready()?;
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        for route in &routes {
            locops_core::domain::UpstreamTarget::new(route.target.host(), route.target.port())?;
            for header in &route.custom_headers {
                header.validate()?;
            }
        }
        let existing_routes = storage.route_repository().list_all_routes()?;
        let _ = hydrate_redacted_route_headers(&mut routes, &existing_routes);
        let custom_cert_pems =
            crate::routes::collect_custom_cert_pems(&storage, &routes, secret_store.as_ref())?;
        let outcome = provider.apply_candidate_with_custom_cert_pems(&routes, &custom_cert_pems)?;
        if outcome.applied {
            let _ = record_storage_snapshot_if_changed(
                &storage,
                provider.as_ref(),
                secret_store.as_ref(),
                &runtime_tls_dir,
                "apply",
                Some("Applied Gateway configuration"),
            );
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_caddy_rollback_config(
    snapshot_id: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<RollbackOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_rollback(provider.as_ref(), snapshot_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Rollback config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_list_config_snapshots(
    limit: Option<usize>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<Vec<GatewayConfigSnapshotSummary>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_config_snapshots(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            limit,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("List config snapshots task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_get_config_snapshot(
    snapshot_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_config_snapshot(&storage, &snapshot_id))
        .await
        .map_err(|e| AppError::internal(format!("Get config snapshot task failed: {e}")))?
}

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn gateway_rollback_to_snapshot(
    snapshot_id: String,
    create_checkpoint: Option<bool>,
    restore_firewall_rules: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let should_checkpoint = create_checkpoint.unwrap_or(true);
    let should_restore_fw = restore_firewall_rules.unwrap_or(false);
    let (outcome, fw_outcome_opt) = tauri::async_runtime::spawn_blocking(move || {
        handle_rollback_to_snapshot_with_firewall(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &snapshot_id,
            should_checkpoint,
            Some(fw.as_ref()),
            should_restore_fw,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Rollback to snapshot task failed: {e}")))??;

    if let Some(ref fw_outcome) = fw_outcome_opt {
        crate::firewall::emit_route_firewall_sync_events(&app, fw_outcome);
    }
    Ok(outcome)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_list_saved_configs(
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<Vec<SavedConfigSummaryDto>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_list_saved_configs(&storage))
        .await
        .map_err(|e| AppError::internal(format!("List saved configs task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_get_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewaySavedConfigEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_saved_config(&storage, &config_id))
        .await
        .map_err(|e| AppError::internal(format!("Get saved config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_convert_config_format(
    content: String,
    from_format: CaddyConfigSourceFormat,
    to_format: CaddyConfigSourceFormat,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ConfigConversionResult, AppError> {
    let provider = provider.inner().clone();
    let storage_opt = storage.require_ready().ok();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_convert_config_format_with_storage(
            storage_opt.as_ref(),
            provider.as_ref(),
            &runtime_tls_dir,
            &content,
            from_format,
            to_format,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Convert config format task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn gateway_save_config(
    name: String,
    description: Option<String>,
    source_kind: String,
    source_format: String,
    raw_content: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<GatewaySavedConfigEntry, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_save_gateway_config(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &name,
            description.as_deref(),
            &source_kind,
            &source_format,
            raw_content.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Save config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_apply_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_apply_saved_config(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &config_id,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply saved config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_delete_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_delete_saved_config(&storage, &config_id))
        .await
        .map_err(|e| AppError::internal(format!("Delete saved config task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_delete_config_snapshot(
    snapshot_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_delete_config_snapshot(&storage, &snapshot_id)
    })
    .await
    .map_err(|e| AppError::internal(format!("Delete snapshot task failed: {e}")))?
}

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn gateway_create_config_checkpoint(
    label: Option<String>,
    note: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let fw_rules = crate::firewall::collect_all_route_firewall_snapshots_for_storage(
            fw.as_ref(),
            &storage,
        );
        handle_create_config_checkpoint_with_firewall(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            label.as_deref(),
            note.as_deref(),
            &fw_rules,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Create config checkpoint task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_diff_config_snapshots(
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ConfigDiffReport, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_diff_config_snapshots(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            base_snapshot_id.as_deref(),
            target_snapshot_id.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Diff config snapshots task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn gateway_update_snapshot_metadata(
    snapshot_id: String,
    label: Option<String>,
    note: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_update_snapshot_metadata(&storage, &snapshot_id, label.as_deref(), note.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Update snapshot metadata task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::application::in_memory::InMemoryPrivilegedHelperAdapter;
    use locops_core::domain::{DomainName, ProjectId, TlsMode, UpstreamTarget};
    use locops_gateway::InMemoryGatewayProvider;

    #[test]
    fn test_caddy_config_handlers() {
        let provider = CaddyGatewayProvider::simulated();

        // 1. Inspect initial config
        let inspection = handle_caddy_inspect_config(&provider, None).expect("inspect");
        assert!(inspection.discovered_routes.is_empty());

        // 2. Preview import
        let raw_caddyfile =
            "app.local.test {\n    reverse_proxy 127.0.0.1:8080\n    encode gzip\n}\n";
        let preview = handle_caddy_import_preview(
            &provider,
            raw_caddyfile,
            CaddyConfigSourceFormat::Caddyfile,
        )
        .expect("preview");
        assert_eq!(preview.imported_routes.len(), 1);
        assert_eq!(preview.preserved_directives.len(), 1);

        // 3. Apply import
        let apply_result = handle_caddy_apply_import(&provider, &preview).expect("apply import");
        assert!(apply_result.applied);
        assert_eq!(apply_result.active_routes_count, 1);

        // 4. Inspect again
        let inspection2 = handle_caddy_inspect_config(&provider, None).expect("inspect active");
        assert_eq!(inspection2.discovered_routes.len(), 1);
        let raw = inspection2.raw_content.as_deref().unwrap_or_default();
        assert!(raw.contains("app.local.test"));
        assert!(raw.contains("encode gzip"));

        // 5. Rollback
        let rb = handle_caddy_rollback(&provider, None).expect("rollback");
        assert!(rb.restored);
        assert_eq!(rb.restored_routes_count, 0);
    }

    #[test]
    fn test_handle_caddy_lifecycle() {
        let helper = InMemoryPrivilegedHelperAdapter::new();
        let outcome = handle_caddy_control(&helper, ServiceAction::Start, Some("caddy"), None)
            .expect("start");
        assert_eq!(outcome.action, ServiceAction::Start);

        let assess = handle_caddy_assess(Some(&helper));
        assert!(!assess.recommended_action.is_empty());
    }

    #[test]
    fn test_handle_caddy_discover() {
        let res = handle_caddy_discover(None, None).expect("caddy discover");
        assert_eq!(res.provider_info.name, "Caddy");
        assert!(!res.candidate_paths.is_empty());

        // Reject arbitrary non-caddy or temp executables
        assert!(handle_caddy_discover(Some("/usr/bin/bash"), None).is_err());
        assert!(handle_caddy_discover(Some("/tmp/caddy"), None).is_err());
        assert!(handle_caddy_discover(Some("relative/caddy.exe"), None).is_err());
    }

    #[test]
    fn test_handlers_with_in_memory_provider() {
        let provider = InMemoryGatewayProvider::new();

        let info = handle_get_info(&provider);
        assert_eq!(info.name, "In-Memory Test Gateway");

        let caps = handle_get_capabilities(&provider);
        assert!(caps.zero_downtime_reload);
        assert!(caps.dry_run_validation);

        let status = handle_get_status(&provider).expect("status");
        assert!(status.is_installed);
        assert_eq!(status.active_routes_count, 0);

        let config = handle_inspect_config(&provider).expect("config");
        assert!(config.routes.is_empty());

        let project_id = ProjectId::new();
        let r1 = Route::new(
            project_id,
            DomainName::parse("web.local.test").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::InternalCa,
            1700000000,
        );

        let validation =
            handle_validate_candidate(&provider, std::slice::from_ref(&r1)).expect("validate");
        assert!(validation.is_valid);

        let apply = handle_apply_candidate(&provider, &[r1]).expect("apply");
        assert!(apply.applied);
        assert_eq!(apply.active_routes_count, 1);

        let rb = handle_rollback(&provider, None).expect("rollback");
        assert!(rb.restored);
        assert_eq!(rb.restored_routes_count, 0);

        let diag = handle_get_diagnostics(&provider).expect("diagnostics");
        assert!(diag.diagnostics_summary.contains("In-Memory Test Gateway"));
    }

    #[test]
    fn test_persisted_config_snapshot_and_rollback_with_undo() {
        use crate::routes::{handle_create_route, CreateRoutePayload};
        use locops_core::domain::Project;
        use locops_core::ports::ProjectRepositoryPort;
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir");

        let proj = Project::new("Snapshot Proj", None, 1_700_000_000).expect("project");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save project");

        // 1. Create v1 route -> records snapshot v1
        let _r1 = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "v1.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3001,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create r1");

        // 2. Create v2 route -> records snapshot v2
        let _r2 = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "v2.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3002,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create r2");

        let snaps = handle_list_config_snapshots(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some(20),
        )
        .expect("list snapshots");
        assert_eq!(snaps.len(), 2);
        assert!(snaps[0].is_active);
        assert_ne!(snaps[0].id, snaps[1].id);

        // 3. Roll back to earlier snapshot -> SQLite routes revert to 1 route, returns previous id for undo without minting duplicate
        let rb = handle_rollback_to_snapshot(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &snaps[1].id,
            true,
        )
        .expect("rollback to earlier snapshot");
        assert!(rb.restored);
        assert_eq!(rb.restored_snapshot_id, snaps[1].id);
        assert_eq!(rb.restored_routes_count, 1);
        let prev_id = rb.previous_snapshot_id.expect("previous_snapshot_id");
        assert_eq!(prev_id, snaps[0].id);

        let routes_after_rb = storage.route_repository().list_all_routes().unwrap();
        assert_eq!(routes_after_rb.len(), 1);
        assert_eq!(routes_after_rb[0].domain.as_str(), "v1.locops.test");

        // 4. Undo rollback back to previous -> restores both routes cleanly
        let undo = handle_rollback_to_snapshot(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &prev_id,
            false,
        )
        .expect("undo rollback");
        assert!(undo.restored);
        assert_eq!(undo.restored_snapshot_id, prev_id);
        assert_eq!(undo.restored_routes_count, 2);

        let routes_after_undo = storage.route_repository().list_all_routes().unwrap();
        assert_eq!(routes_after_undo.len(), 2);
    }

    #[test]
    fn test_route_toggles_and_inactive_edits_do_not_spam_snapshot_history() {
        use crate::routes::{handle_create_route, handle_toggle_route_status, CreateRoutePayload};
        use locops_core::domain::Project;
        use locops_core::ports::ProjectRepositoryPort;
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir");

        let proj = Project::new("History Dedup Proj", None, 1_700_000_000).expect("project");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save project");

        let r1 = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "one.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 4001,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create r1");

        let _r2_inactive = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "two.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 4002,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: false,
            },
        )
        .expect("create inactive r2");

        // Rapid Off -> On -> Off -> On toggles on r1 must NOT mint new versions
        for enabled in [false, true, false, true, false] {
            handle_toggle_route_status(
                &storage,
                &provider,
                &secret_store,
                tls_dir.path(),
                &r1.id.to_string(),
                enabled,
                Some(false),
            )
            .expect("toggle route");
        }

        let snaps = handle_list_config_snapshots(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some(20),
        )
        .expect("list snapshots");
        assert_eq!(
            snaps.len(),
            1,
            "Inactive route creation + repeated toggles must not spam snapshot history"
        );
    }

    #[test]
    fn test_saved_config_summary_dto_serializes_snake_case() {
        let dto = SavedConfigSummaryDto {
            id: "cfg-1".to_string(),
            name: "Dev".to_string(),
            description: Some("Local dev".to_string()),
            source_format: "json".to_string(),
            config_hash: "abc".to_string(),
            routes_count: 5,
            active_routes_count: 3,
            has_preserved_directives: true,
            is_matching_active: false,
            created_at_epoch_s: 1_700_000_000,
            updated_at_epoch_s: 1_700_000_100,
        };
        let json = serde_json::to_value(&dto).expect("serialize SavedConfigSummaryDto");
        assert_eq!(json["source_format"], "json");
        assert_eq!(json["routes_count"], 5);
        assert_eq!(json["active_routes_count"], 3);
        assert_eq!(json["has_preserved_directives"], true);
        assert_eq!(json["is_matching_active"], false);
        assert_eq!(json["created_at_epoch_s"], 1_700_000_000);
        assert_eq!(json["updated_at_epoch_s"], 1_700_000_100);
        assert!(json.get("activeRoutesCount").is_none());
    }

    #[test]
    fn test_config_checkpoint_diff_and_metadata_update() {
        use crate::routes::{
            handle_create_route, handle_update_route, CreateRoutePayload, UpdateRoutePayload,
        };
        use locops_core::domain::{HeaderDirection, HeaderRule, Project};
        use locops_core::ports::ProjectRepositoryPort;
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir");

        let proj = Project::new("Diff Project", None, 1_700_000_000).expect("project");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save project");

        let route = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "diff.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3100,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: vec![HeaderRule::new(
                    "Authorization",
                    "Bearer TOP_SECRET_JWT",
                    HeaderDirection::Request,
                )],
                auto_apply: true,
            },
        )
        .expect("create route");

        let checkpoint = handle_create_config_checkpoint(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some("  Before API switch  "),
            Some("  Baseline note  "),
        )
        .expect("create checkpoint");
        assert_eq!(checkpoint.trigger_kind, "manual");
        assert_eq!(checkpoint.label.as_deref(), Some("Before API switch"));
        assert_eq!(checkpoint.note.as_deref(), Some("Baseline note"));
        assert!(checkpoint.state_snapshot.is_some());

        let snap_serialized = serde_json::to_string(&checkpoint.state_snapshot).unwrap();
        assert!(!snap_serialized.contains("TOP_SECRET_JWT"));

        // Edit route after checkpoint
        handle_update_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            UpdateRoutePayload {
                id: route.id.to_string(),
                project_id: None,
                domain: "diff.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3200,
                tls_mode: Some("disabled".to_string()),
                websocket_support: false,
                custom_headers: vec![HeaderRule::new(
                    "X-API-Key",
                    "SECRET_KEY_2",
                    HeaderDirection::Request,
                )],
                auto_apply: true,
            },
        )
        .expect("update route");

        // 1. Diff checkpoint vs live current state
        let live_diff = handle_diff_config_snapshots(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some(&checkpoint.id),
            None,
        )
        .expect("diff checkpoint vs live");
        assert!(live_diff.has_changes);
        assert!(live_diff.includes_projects_and_domains);
        assert_eq!(live_diff.routes_modified, 1);
        assert!(live_diff.redacted_headers_count >= 2);
        assert!(live_diff.unified_caddyfile_diff.contains("127.0.0.1:3100"));
        assert!(live_diff.unified_caddyfile_diff.contains("127.0.0.1:3200"));
        let diff_json = serde_json::to_string(&live_diff).unwrap();
        assert!(!diff_json.contains("TOP_SECRET_JWT"));
        assert!(!diff_json.contains("SECRET_KEY_2"));

        // 2. Manual checkpoint metadata editing + input validation
        let too_long_label = "a".repeat(81);
        let too_long_note = "n".repeat(281);
        assert!(handle_create_config_checkpoint(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some("bad\nlabel"),
            None,
        )
        .is_err());
        assert!(handle_create_config_checkpoint(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            None,
            Some(&too_long_note),
        )
        .is_err());
        assert!(handle_update_snapshot_metadata(
            &storage,
            &checkpoint.id,
            Some(&too_long_label),
            None
        )
        .is_err());
        assert!(handle_update_snapshot_metadata(
            &storage,
            &checkpoint.id,
            Some("bad\r\nlabel"),
            None
        )
        .is_err());
        assert!(handle_update_snapshot_metadata(
            &storage,
            &checkpoint.id,
            None,
            Some(&too_long_note),
        )
        .is_err());
        assert!(
            handle_update_snapshot_metadata(&storage, "missing-snap-id", Some("Label"), None,)
                .is_err()
        );

        let updated = handle_update_snapshot_metadata(
            &storage,
            &checkpoint.id,
            Some("Updated Label"),
            Some("Updated Note"),
        )
        .expect("update metadata");
        assert_eq!(updated.label.as_deref(), Some("Updated Label"));
        assert_eq!(updated.note.as_deref(), Some("Updated Note"));
    }

    #[test]
    fn test_rollback_creates_manual_checkpoint_only_when_unsaved_and_respects_flag() {
        use crate::routes::{handle_create_route, CreateRoutePayload};
        use locops_core::domain::{DomainName, Project, Route, TlsMode, UpstreamTarget};
        use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir");

        let proj = Project::new("Checkpoint Behavior", None, 1_700_000_000).expect("project");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save project");

        // 1. Seed a single snapshot via handle_create_route
        handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "base.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3001,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create base route");

        let baseline = handle_list_config_snapshots(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some(20),
        )
        .expect("list baseline")
        .into_iter()
        .next()
        .expect("baseline snapshot");

        // 2. Introduce unsaved live state directly in SQLite (simulating external/unsaved state)
        let unsaved_route = Route::new(
            proj.id,
            DomainName::parse("unsaved.locops.test").unwrap(),
            UpstreamTarget::parse("127.0.0.1:3999").unwrap(),
            TlsMode::Disabled,
            1_700_000_100,
        );
        storage
            .route_repository()
            .save_route(&unsaved_route)
            .expect("save unsaved route");

        // Rollback with create_checkpoint = false -> no new snapshot, no previous_snapshot_id
        let rb_no_cp = handle_rollback_to_snapshot(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &baseline.id,
            false,
        )
        .expect("rollback without checkpoint");
        assert!(rb_no_cp.previous_snapshot_id.is_none());
        let snaps_after_no_cp = storage
            .gateway_snapshot_repository()
            .list_snapshots(20)
            .unwrap();
        assert_eq!(snaps_after_no_cp.len(), 1);

        // 3. Re-add unsaved state and roll back with create_checkpoint = true -> creates manual checkpoint
        storage
            .route_repository()
            .save_route(&unsaved_route)
            .expect("save unsaved route again");
        let rb_with_cp = handle_rollback_to_snapshot(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &baseline.id,
            true,
        )
        .expect("rollback with manual checkpoint");
        let created_cp_id = rb_with_cp
            .previous_snapshot_id
            .expect("manual checkpoint id");
        let created_cp = storage
            .gateway_snapshot_repository()
            .get_snapshot(&created_cp_id)
            .unwrap()
            .expect("load created checkpoint");
        assert_eq!(created_cp.trigger_kind, "manual");
        assert!(created_cp
            .note
            .as_deref()
            .unwrap_or("")
            .starts_with("Checkpoint before restoring #"));

        // 4. Rolling back while live state matches baseline does not mint a duplicate snapshot
        let rb_already_saved = handle_rollback_to_snapshot(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &created_cp_id,
            true,
        )
        .expect("rollback when state already in history");
        assert_eq!(
            rb_already_saved.previous_snapshot_id.as_deref(),
            Some(baseline.id.as_str())
        );
        let snaps_final = storage
            .gateway_snapshot_repository()
            .list_snapshots(20)
            .unwrap();
        assert_eq!(snaps_final.len(), 2);
    }

    #[test]
    fn test_rollback_restores_deleted_project_and_missing_firewall_rules() {
        use crate::firewall::{
            collect_all_route_firewall_snapshots_for_storage, handle_apply_firewall_rule,
            remove_route_bound_firewall_rules, CreateFirewallRulePayload,
        };
        use crate::routes::{handle_create_route, CreateRoutePayload};
        use locops_core::application::firewall_service::FirewallService;
        use locops_core::application::in_memory::{
            InMemoryFirewallDiscovery, InMemoryFirewallManager,
        };
        use locops_core::domain::Project;
        use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir");
        let fw_manager = std::sync::Arc::new(InMemoryFirewallManager::new());
        let fw_discovery = std::sync::Arc::new(InMemoryFirewallDiscovery::new());
        let fw_service = FirewallService::new(fw_manager, fw_discovery);

        let mut project = Project::new("Restorable Workspace", None, 1_700_000_000).expect("proj");
        project.icon = "rocket".to_string();
        storage
            .project_repository()
            .save_project(&project)
            .expect("save project");

        let route = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            CreateRoutePayload {
                project_id: project.id.to_string(),
                domain: "fw.locops.test".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 9095,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create route");

        let rule_id = format!("route-{}-9095", route.id);
        handle_apply_firewall_rule(
            &fw_service,
            CreateFirewallRulePayload {
                rule_id: rule_id.clone(),
                display_name: "Route fw.locops.test:9095".to_string(),
                direction: Some("Inbound".to_string()),
                action: Some("Allow".to_string()),
                protocol: Some("TCP".to_string()),
                port: 9095,
                profile: Some("Private".to_string()),
                profiles: Vec::new(),
                remote_ips: Vec::new(),
                route_id: Some(route.id.to_string()),
            },
        )
        .expect("apply bound firewall rule");

        let fw_snaps = collect_all_route_firewall_snapshots_for_storage(&fw_service, &storage);
        let cp = handle_create_config_checkpoint_with_firewall(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            Some("With Firewall Port"),
            None,
            &fw_snaps,
        )
        .expect("checkpoint with fw");
        assert_eq!(
            cp.state_snapshot
                .as_ref()
                .unwrap()
                .route_firewall_rules
                .len(),
            1
        );

        // Delete project & its firewall rule (simulating storage_delete_project cascade)
        assert!(storage
            .project_repository()
            .delete_project(&project.id)
            .unwrap());
        let rem_fw = remove_route_bound_firewall_rules(&fw_service, &[route.id.to_string()]);
        assert_eq!(rem_fw.synced_ports, vec![9095]);
        assert!(fw_service.query_scoped_rule(&rule_id).unwrap().is_none());

        // Roll back to checkpoint with restore_firewall_rules = true
        let (outcome, fw_restore_opt) = handle_rollback_to_snapshot_with_firewall(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &cp.id,
            false,
            Some(&fw_service),
            true,
        )
        .expect("rollback restoring project and fw");
        assert_eq!(outcome.restored_routes_count, 1);
        assert_eq!(outcome.restored_projects_count, 1);
        assert_eq!(outcome.firewall_restored_ports, vec![9095]);
        assert!(outcome.firewall_warning.is_none());
        assert!(fw_restore_opt.is_some());

        let projects = storage.project_repository().list_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].id, project.id);
        assert_eq!(projects[0].name, "Restorable Workspace");
        assert_eq!(
            storage.route_repository().list_all_routes().unwrap()[0].project_id,
            project.id
        );
        assert_eq!(
            fw_service
                .query_scoped_rule(&rule_id)
                .unwrap()
                .unwrap()
                .port,
            9095
        );
    }

    #[test]
    fn test_inspect_history_saved_json_custom_cert_and_secret_redaction_hydration() {
        use crate::certificates::{handle_import_certificate, ImportCertificatePayload};
        use crate::routes::{handle_create_route, CreateRoutePayload};
        use locops_core::domain::{HeaderDirection, HeaderRule, Project, TlsMode};
        use locops_core::ports::ProjectRepositoryPort;
        use locops_secrets::InMemorySecretStore;
        use tempfile::tempdir;

        const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD\nDAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK\ndGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5\nVx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm\nYSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO\nYl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw\nIGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ\nBQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF\nBwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV\nHQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr\nUWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4\niSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N\nwY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0\nrhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA\ntvY2zD5GD2/JeLmx87azdx4=\n-----END CERTIFICATE-----";
        const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgExampleKeyDataNotReal\n-----END PRIVATE KEY-----";

        let dir = tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths {
            data_dir: dir.path().join("data"),
            config_dir: dir.path().join("config"),
            log_dir: dir.path().join("logs"),
            cache_dir: dir.path().join("cache"),
            resource_dir: dir.path().join("resources"),
        };
        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();

        let proj = Project::new("Custom TLS App", None, 1_700_000_000).expect("proj");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save proj");

        let cert = handle_import_certificate(
            &storage,
            &paths,
            &secret_store,
            ImportCertificatePayload {
                certificate_pem: CERT_PEM.to_string(),
                private_key_pem: KEY_PEM.to_string(),
                description: None,
            },
        )
        .expect("import custom cert");

        let _route = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "test.local".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 4100,
                tls_mode: Some("custom_cert".to_string()),
                websocket_support: true,
                custom_headers: vec![
                    HeaderRule::new(
                        "Authorization",
                        "Bearer TOP_SECRET_999",
                        HeaderDirection::Request,
                    ),
                    HeaderRule::new("X-Public-Id", "app-42", HeaderDirection::Response),
                ],
                auto_apply: true,
            },
        )
        .expect("create custom cert route");

        // 1. Inspect active config shows custom cert tls path, redacts secret header, no bogus directives
        let inspection = handle_caddy_inspect_config_with_storage(
            Some(&storage),
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            None,
        )
        .expect("inspect with storage");
        let inspected_raw = inspection.raw_content.expect("raw_content");
        assert!(inspected_raw.contains(&format!("{}.crt", cert.id)));
        assert!(!inspected_raw.contains("tls internal"));
        assert!(!inspected_raw.contains("TOP_SECRET_999"));
        assert!(inspected_raw.contains("header_up Authorization \"[REDACTED]\""));
        assert!(inspected_raw.contains("header_down X-Public-Id \"app-42\""));
        assert!(inspection.unmanaged_directives.is_empty());

        // 2. History snapshot entry also redacts caddyfile_preview
        let snaps = handle_list_config_snapshots(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            Some(10),
        )
        .unwrap();
        let entry = handle_get_config_snapshot(&storage, &snaps[0].id).unwrap();
        assert!(!entry.caddyfile_preview.contains("TOP_SECRET_999"));
        assert!(entry.caddyfile_preview.contains("\"[REDACTED]\""));

        // 3. Save custom profile copied from redacted Caddyfile -> preserves secret header for existing route
        let saved_from_redacted = handle_save_gateway_config(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            "From Active",
            None,
            "custom",
            "caddyfile",
            Some(&inspected_raw),
        )
        .expect("save custom profile from redacted");
        assert!(
            !saved_from_redacted.raw_content.contains("TOP_SECRET_999"),
            "saved raw_content must remain redacted for UI"
        );
        assert_eq!(saved_from_redacted.routes[0].tls_mode, TlsMode::CustomCert);
        assert_eq!(
            saved_from_redacted.routes[0]
                .custom_headers
                .iter()
                .find(|h| h.name == "Authorization")
                .unwrap()
                .value,
            "[REDACTED]",
            "persisted saved profile routes must redact sensitive header values"
        );
        let apply_redacted_res = handle_apply_saved_config(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            &saved_from_redacted.id,
        )
        .expect("apply saved redacted profile hydrates secret from SecretStore");
        assert!(apply_redacted_res.restored);
        let live_routes_after_redacted_apply =
            storage.route_repository().list_all_routes().unwrap();
        assert_eq!(
            live_routes_after_redacted_apply[0]
                .custom_headers
                .iter()
                .find(|h| h.name == "Authorization")
                .unwrap()
                .value,
            "Bearer TOP_SECRET_999",
            "applying saved redacted profile must hydrate live route secret via SecretStore"
        );

        // 4. Save current as JSON (has load_files referencing runtime/tls/<id>.key, NOT on disk) and apply it
        let saved_json = handle_save_gateway_config(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            "Current JSON",
            None,
            "current",
            "json",
            None,
        )
        .expect("save current json");
        assert!(!saved_json.raw_content.contains("TOP_SECRET_999"));
        assert!(saved_json.raw_content.contains("load_files"));

        let apply_res = handle_apply_saved_config(
            &storage,
            &provider,
            &secret_store,
            &paths.runtime_tls_dir(),
            &saved_json.id,
        )
        .expect("apply saved json custom cert profile");
        assert!(apply_res.restored);
        assert!(
            !paths
                .runtime_tls_dir()
                .join(format!("{}.key", cert.id))
                .exists(),
            "applying JSON profile must NOT materialize .key files onto disk"
        );

        // 5. Converting JSON with UUID-named certs back to Caddyfile via storage hints preserves custom tls
        let conv = handle_convert_config_format_with_storage(
            Some(&storage),
            &provider,
            &paths.runtime_tls_dir(),
            &saved_json.raw_content,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
        )
        .expect("convert json -> caddyfile with storage hints");
        assert!(!conv.has_lossy_blocks, "warnings: {:?}", conv.warnings);
        assert!(conv.converted_content.contains(&format!("{}.crt", cert.id)));
        assert!(!conv.converted_content.contains("TOP_SECRET_999"));
    }
}
