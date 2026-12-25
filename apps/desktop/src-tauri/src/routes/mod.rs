//! Reverse-proxy route IPC command handlers, validation, backend probing, and Gateway synchronization.

use std::collections::HashMap;
use std::path::Path;
#[cfg(not(test))]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use locops_core::domain::{
    AppError, BackendProbeResult, CertificateSource, DomainError, DomainName, DomainRegistryEntry,
    HeaderRule, ProjectId, Route, RouteId, RoutePreviewResult, RouteStatus, SecretRef, TlsMode,
    UpstreamTarget, SECRET_URI_SCHEME,
};
use locops_core::ports::{
    ApplyOutcome, CertificateRepositoryPort, DomainRepositoryPort, GatewayProviderPort,
    ProjectRepositoryPort, RouteRepositoryPort, SecretStorePort,
};
use locops_gateway::caddy::config::{
    compute_routes_hash, CaddyConfigGenerator, CaddyConfigValidator,
};
use locops_gateway::{CaddyGatewayProvider, CustomTlsPemPair};
use locops_platform::probe_upstream_target;
use locops_storage::SqliteStorage;

use crate::certificates::{expected_runtime_key_path, materialize_private_key};
#[cfg(not(test))]
use crate::paths::AppPaths;
#[cfg(not(test))]
use crate::storage_state::ManagedStorage;

fn default_true() -> bool {
    true
}

/// Payload for creating a new reverse-proxy Route.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRoutePayload {
    pub project_id: String,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: Option<String>,
    #[serde(default = "default_true")]
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
    #[serde(default = "default_true")]
    pub auto_apply: bool,
}

/// Payload for updating an existing reverse-proxy Route.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRoutePayload {
    pub id: String,
    pub project_id: Option<String>,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: Option<String>,
    #[serde(default = "default_true")]
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
    #[serde(default = "default_true")]
    pub auto_apply: bool,
}

fn parse_tls_mode(s: Option<&str>) -> TlsMode {
    match s.map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("disabled") | Some("off") | Some("http") => TlsMode::Disabled,
        Some("custom") | Some("custom_cert") | Some("customcert") => TlsMode::CustomCert,
        Some("internal") | Some("internalca") | Some("internal_ca") => TlsMode::InternalCa,
        _ => TlsMode::Auto,
    }
}

/// Collects custom imported `(cert_path, runtime_key_path)` mappings for any `CustomCert` route.
/// When `materialize` is true, fetches `locops-secret://` private keys from `SecretStorePort`
/// into restricted runtime files inside `runtime_tls_dir` for Caddy consumption.
pub(crate) fn collect_custom_cert_map(
    storage: &SqliteStorage,
    routes: &[Route],
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    materialize: bool,
) -> Result<HashMap<String, (String, String)>, AppError> {
    let mut map = HashMap::new();
    let needs_custom = routes.iter().any(|r| r.tls_mode == TlsMode::CustomCert);
    if !needs_custom {
        return Ok(map);
    }
    let certs = storage.certificate_repository().list_all()?;
    for route in routes {
        if route.tls_mode != TlsMode::CustomCert {
            continue;
        }
        let domain_str = route.domain.as_str();
        if let Some(cert) = certs.iter().find(|c| {
            c.source == CertificateSource::CustomImported
                && c.cert_path.is_some()
                && c.key_ref.is_some()
                && c.matches_domain(domain_str)
        }) {
            if let (Some(cert_path), Some(key_ref)) = (&cert.cert_path, &cert.key_ref) {
                let resolved_key_path = if materialize {
                    materialize_private_key(&cert.id, key_ref, secret_store, runtime_tls_dir)?
                } else {
                    expected_runtime_key_path(&cert.id, key_ref, runtime_tls_dir)
                };
                map.insert(
                    domain_str.to_string(),
                    (cert_path.clone(), resolved_key_path.display().to_string()),
                );
            }
        }
    }
    Ok(map)
}

/// Builds a domain -> `(cert_path, expected_runtime_key_path)` hint map from the local custom certificate
/// inventory for a given list of hostnames without touching disk or exposing secrets.
pub(crate) fn collect_domain_cert_hints_for_hosts(
    storage: &SqliteStorage,
    hosts: &[String],
    runtime_tls_dir: &Path,
) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    if hosts.is_empty() {
        return map;
    }
    let Ok(certs) = storage.certificate_repository().list_all() else {
        return map;
    };
    for host in hosts {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(cert) = certs.iter().find(|c| {
            c.source == CertificateSource::CustomImported
                && c.cert_path.is_some()
                && c.key_ref.is_some()
                && c.matches_domain(trimmed)
        }) {
            if let (Some(cert_path), Some(key_ref)) = (&cert.cert_path, &cert.key_ref) {
                let key_path = expected_runtime_key_path(&cert.id, key_ref, runtime_tls_dir);
                map.insert(
                    trimmed.to_ascii_lowercase(),
                    (cert_path.clone(), key_path.display().to_string()),
                );
            }
        }
    }
    map
}

/// Collects in-memory PEM certificate + private key pairs for `CustomCert` routes
/// so Caddy loads them via `tls.certificates.load_pem` without touching user-profile ACLs or writing keys to disk.
pub(crate) fn collect_custom_cert_pems(
    storage: &SqliteStorage,
    routes: &[Route],
    secret_store: &dyn SecretStorePort,
) -> Result<HashMap<String, CustomTlsPemPair>, AppError> {
    let mut map = HashMap::new();
    let needs_custom = routes.iter().any(|r| r.tls_mode == TlsMode::CustomCert);
    if !needs_custom {
        return Ok(map);
    }

    let certs = storage.certificate_repository().list_all()?;
    for route in routes {
        if route.tls_mode != TlsMode::CustomCert {
            continue;
        }
        let domain_str = route.domain.as_str();
        if let Some(cert) = certs.iter().find(|c| {
            c.source == CertificateSource::CustomImported
                && c.cert_path.is_some()
                && c.key_ref.is_some()
                && c.matches_domain(domain_str)
        }) {
            if let (Some(cert_path), Some(key_ref)) = (&cert.cert_path, &cert.key_ref) {
                let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| {
                    AppError::platform(format!(
                        "Failed reading imported certificate PEM '{}': {e}",
                        cert_path
                    ))
                })?;
                let key_pem = if key_ref.starts_with(SECRET_URI_SCHEME) {
                    let secret_ref = SecretRef::from_uri(key_ref)?;
                    let secret = secret_store.get_secret(&secret_ref)?.ok_or_else(|| {
                        AppError::not_found(format!(
                            "Private key secret missing from SecretStore for certificate '{}'",
                            cert.id
                        ))
                    })?;
                    String::from_utf8(secret.expose_bytes().to_vec()).map_err(|e| {
                        AppError::validation(format!(
                            "Stored private key for certificate '{}' is not valid UTF-8 PEM: {e}",
                            cert.id
                        ))
                    })?
                } else {
                    std::fs::read_to_string(key_ref).map_err(|e| {
                        AppError::platform(format!(
                            "Failed reading legacy private key PEM '{}': {e}",
                            key_ref
                        ))
                    })?
                };
                map.insert(
                    domain_str.to_string(),
                    CustomTlsPemPair { cert_pem, key_pem },
                );
            }
        }
    }
    Ok(map)
}

/// Removes `domain_registry` entry for `domain` if no remaining route references it.
fn cleanup_orphaned_domain_entry(
    storage: &SqliteStorage,
    domain: &DomainName,
) -> Result<(), AppError> {
    let route_repo = storage.route_repository();
    if route_repo.find_by_domain(domain)?.is_none() {
        let domain_repo = storage.domain_repository();
        let _ = domain_repo.delete(domain)?;
    }
    Ok(())
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Lists all routes, optionally filtered by project ID.
pub fn handle_list_routes(
    storage: &SqliteStorage,
    project_id: Option<&str>,
) -> Result<Vec<Route>, AppError> {
    let repo = storage.route_repository();
    if let Some(pid_str) = project_id {
        let pid = ProjectId::parse(pid_str)?;
        repo.list_routes_for_project(&pid).map_err(Into::into)
    } else {
        repo.list_all_routes().map_err(Into::into)
    }
}

/// Retrieves a specific route by ID.
pub fn handle_get_route(storage: &SqliteStorage, id: &str) -> Result<Option<Route>, AppError> {
    let repo = storage.route_repository();
    let route_id = RouteId::parse(id)?;
    repo.get_route(&route_id).map_err(Into::into)
}

/// Creates a new Route with validation and optional Gateway synchronization.
pub fn handle_create_route(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    payload: CreateRoutePayload,
) -> Result<Route, AppError> {
    let route_repo = storage.route_repository();
    let domain_repo = storage.domain_repository();
    let project_repo = storage.project_repository();

    let project_id = ProjectId::parse(&payload.project_id)?;
    if project_repo.get_project(&project_id)?.is_none() {
        return Err(DomainError::ProjectNotFound(payload.project_id).into());
    }

    let domain = DomainName::parse(&payload.domain)?;
    let target = UpstreamTarget::new(&payload.target_host, payload.target_port)?;
    let tls_mode = parse_tls_mode(payload.tls_mode.as_deref());
    for header in &payload.custom_headers {
        header.validate()?;
    }

    if let Some(existing) = route_repo.find_by_domain(&domain)? {
        return Err(DomainError::RouteConflict(existing.domain.to_string()).into());
    }

    let now = current_epoch_s();
    let mut candidate = Route::new(project_id, domain.clone(), target, tls_mode, now)
        .with_options(payload.websocket_support, payload.custom_headers);

    if payload.auto_apply {
        let mut active_routes: Vec<Route> = route_repo
            .list_all_routes()?
            .into_iter()
            .filter(|r| r.status == RouteStatus::Active)
            .collect();
        active_routes.push(candidate.clone());

        let validation = provider.validate_candidate(&active_routes)?;
        if !validation.is_valid {
            let msg = validation.diagnostics.join("; ");
            return Err(
                DomainError::Validation(format!("Candidate validation failed: {msg}")).into(),
            );
        }

        // Try applying to Caddy with any in-memory custom certificates
        let custom_cert_pems = collect_custom_cert_pems(storage, &active_routes, secret_store)?;
        match provider.apply_candidate_with_custom_cert_pems(&active_routes, &custom_cert_pems) {
            Ok(outcome) if outcome.applied => {
                candidate.status = RouteStatus::Active;
            }
            Ok(outcome) => {
                tracing::warn!(
                    "Gateway rejected route candidate: {}; saving route in inactive state",
                    outcome.message
                );
                candidate.status = RouteStatus::Inactive;
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to communicate with Caddy Gateway: {e}; saving route in inactive state"
                );
                candidate.status = RouteStatus::Inactive;
            }
        }
    } else {
        candidate.status = RouteStatus::Inactive;
    }

    route_repo.save_route(&candidate)?;

    // Automatically synchronize into domain registry
    let domain_entry = DomainRegistryEntry::new(
        domain.clone(),
        None,
        Some(candidate.id),
        Some(candidate.project_id),
        Some("Auto-registered via route".to_string()),
        now,
    );
    domain_repo.save(&domain_entry)?;

    let _ = crate::gateway::record_storage_snapshot_if_changed(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        "route_change",
        Some(&format!("Created route {}", candidate.domain)),
    );

    tracing::info!(route_id = %candidate.id, domain = %candidate.domain, "Created reverse proxy route");
    Ok(candidate)
}

/// Updates an existing Route and optionally synchronizes with Gateway.
pub fn handle_update_route(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    payload: UpdateRoutePayload,
) -> Result<Route, AppError> {
    let route_repo = storage.route_repository();
    let domain_repo = storage.domain_repository();
    let project_repo = storage.project_repository();

    let route_id = RouteId::parse(&payload.id)?;
    let existing = route_repo
        .get_route(&route_id)?
        .ok_or_else(|| DomainError::RouteNotFound(payload.id.clone()))?;

    let project_id = match payload.project_id {
        Some(pid_str) => {
            let pid = ProjectId::parse(&pid_str)?;
            if pid != existing.project_id && project_repo.get_project(&pid)?.is_none() {
                return Err(DomainError::ProjectNotFound(pid_str).into());
            }
            pid
        }
        None => existing.project_id,
    };

    let domain = DomainName::parse(&payload.domain)?;
    let target = UpstreamTarget::new(&payload.target_host, payload.target_port)?;
    let tls_mode = parse_tls_mode(payload.tls_mode.as_deref());
    for header in &payload.custom_headers {
        header.validate()?;
    }

    if domain != existing.domain {
        if let Some(conflict) = route_repo.find_by_domain(&domain)? {
            if conflict.id != existing.id {
                return Err(DomainError::RouteConflict(conflict.domain.to_string()).into());
            }
        }
    }

    let updated = Route {
        id: existing.id,
        project_id,
        domain: domain.clone(),
        target,
        tls_mode,
        status: existing.status,
        created_at_epoch_s: existing.created_at_epoch_s,
        websocket_support: payload.websocket_support,
        custom_headers: payload.custom_headers,
    };

    if payload.auto_apply && updated.status == RouteStatus::Active {
        let active_routes: Vec<Route> = route_repo
            .list_all_routes()?
            .into_iter()
            .map(|r| {
                if r.id == updated.id {
                    updated.clone()
                } else {
                    r
                }
            })
            .filter(|r| r.status == RouteStatus::Active)
            .collect();

        let validation = provider.validate_candidate(&active_routes)?;
        if !validation.is_valid {
            let msg = validation.diagnostics.join("; ");
            return Err(
                DomainError::Validation(format!("Candidate validation failed: {msg}")).into(),
            );
        }

        let custom_cert_pems = collect_custom_cert_pems(storage, &active_routes, secret_store)?;
        let outcome =
            provider.apply_candidate_with_custom_cert_pems(&active_routes, &custom_cert_pems)?;
        if !outcome.applied {
            return Err(AppError::gateway(format!(
                "Gateway rejected updated route configuration: {}",
                outcome.message
            )));
        }
    }

    route_repo.save_route(&updated)?;

    let now = current_epoch_s();
    let domain_entry = DomainRegistryEntry::new(
        domain.clone(),
        None,
        Some(updated.id),
        Some(updated.project_id),
        Some("Auto-registered via route".to_string()),
        now,
    );
    domain_repo.save(&domain_entry)?;

    if domain != existing.domain {
        cleanup_orphaned_domain_entry(storage, &existing.domain)?;
    }

    let _ = crate::gateway::record_storage_snapshot_if_changed(
        storage,
        provider,
        secret_store,
        runtime_tls_dir,
        "route_change",
        Some(&format!("Updated route {}", updated.domain)),
    );

    tracing::info!(route_id = %updated.id, domain = %updated.domain, "Updated reverse proxy route");
    Ok(updated)
}

/// Deletes a route and updates the Gateway Provider.
pub fn handle_delete_route(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
    id: &str,
    auto_apply: Option<bool>,
) -> Result<bool, AppError> {
    let route_repo = storage.route_repository();
    let route_id = RouteId::parse(id)?;
    let route = route_repo.get_route(&route_id)?;
    let Some(existing) = route else {
        return Ok(false);
    };

    let should_apply = auto_apply.unwrap_or(true);
    if should_apply && existing.status == RouteStatus::Active {
        let remaining_active: Vec<Route> = route_repo
            .list_all_routes()?
            .into_iter()
            .filter(|r| r.id != existing.id && r.status == RouteStatus::Active)
            .collect();

        let custom_cert_pems = collect_custom_cert_pems(storage, &remaining_active, secret_store)?;
        let outcome =
            provider.apply_candidate_with_custom_cert_pems(&remaining_active, &custom_cert_pems)?;
        if !outcome.applied {
            return Err(AppError::gateway(format!(
                "Gateway rejected route removal: {}",
                outcome.message
            )));
        }
    }

    let deleted = route_repo.delete_route(&route_id)?;
    if deleted {
        cleanup_orphaned_domain_entry(storage, &existing.domain)?;
        let _ = crate::gateway::record_storage_snapshot_if_changed(
            storage,
            provider,
            secret_store,
            runtime_tls_dir,
            "route_change",
            Some(&format!("Deleted route {}", existing.domain)),
        );
    }
    tracing::info!(route_id = %id, deleted = %deleted, "Deleted reverse proxy route");
    Ok(deleted)
}

/// Toggles the operational status of a Route (Active <-> Inactive).
pub fn handle_toggle_route_status(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    _runtime_tls_dir: &Path,
    id: &str,
    enabled: bool,
    auto_apply: Option<bool>,
) -> Result<Route, AppError> {
    let route_repo = storage.route_repository();
    let route_id = RouteId::parse(id)?;
    let mut route = route_repo
        .get_route(&route_id)?
        .ok_or_else(|| DomainError::RouteNotFound(id.to_string()))?;

    route.status = if enabled {
        RouteStatus::Active
    } else {
        RouteStatus::Inactive
    };

    let should_apply = auto_apply.unwrap_or(true);
    if should_apply {
        let candidate_set: Vec<Route> = route_repo
            .list_all_routes()?
            .into_iter()
            .map(|r| if r.id == route.id { route.clone() } else { r })
            .filter(|r| r.status == RouteStatus::Active)
            .collect();

        let validation = provider.validate_candidate(&candidate_set)?;
        if !validation.is_valid {
            let msg = validation.diagnostics.join("; ");
            return Err(
                DomainError::Validation(format!("Candidate validation failed: {msg}")).into(),
            );
        }

        let custom_cert_pems = collect_custom_cert_pems(storage, &candidate_set, secret_store)?;
        let outcome =
            provider.apply_candidate_with_custom_cert_pems(&candidate_set, &custom_cert_pems)?;
        if !outcome.applied {
            return Err(AppError::gateway(format!(
                "Gateway rejected route status change: {}",
                outcome.message
            )));
        }
    }

    route_repo.save_route(&route)?;
    crate::gateway::reactivate_snapshot_on_toggle(storage);
    tracing::info!(route_id = %id, status = ?route.status, "Toggled reverse proxy route status");
    Ok(route)
}

/// Atomically toggles all routes belonging to `project_id` with a single Caddy validation/apply.
pub fn handle_toggle_project_routes(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    _runtime_tls_dir: &Path,
    project_id: &str,
    enabled: bool,
    auto_apply: Option<bool>,
) -> Result<Vec<Route>, AppError> {
    let pid = ProjectId::parse(project_id)?;
    let route_repo = storage.route_repository();
    let all_routes = route_repo.list_all_routes()?;
    let target_status = if enabled {
        RouteStatus::Active
    } else {
        RouteStatus::Inactive
    };

    let mut updated_all = Vec::with_capacity(all_routes.len());
    let mut updated_project_routes = Vec::new();
    for mut route in all_routes {
        if route.project_id == pid {
            route.status = target_status;
            updated_project_routes.push(route.clone());
        }
        updated_all.push(route);
    }

    if updated_project_routes.is_empty() {
        return Ok(Vec::new());
    }

    let should_apply = auto_apply.unwrap_or(true);
    if should_apply {
        let candidate_set: Vec<Route> = updated_all
            .iter()
            .filter(|r| r.status == RouteStatus::Active)
            .cloned()
            .collect();

        let validation = provider.validate_candidate(&candidate_set)?;
        if !validation.is_valid {
            let msg = validation.diagnostics.join("; ");
            return Err(
                DomainError::Validation(format!("Candidate validation failed: {msg}")).into(),
            );
        }

        let custom_cert_pems = collect_custom_cert_pems(storage, &candidate_set, secret_store)?;
        let outcome =
            provider.apply_candidate_with_custom_cert_pems(&candidate_set, &custom_cert_pems)?;
        if !outcome.applied {
            return Err(AppError::gateway(format!(
                "Gateway rejected project routes status change: {}",
                outcome.message
            )));
        }
    }

    for route in &updated_project_routes {
        route_repo.save_route(route)?;
    }
    crate::gateway::reactivate_snapshot_on_toggle(storage);
    tracing::info!(
        project_id = %project_id,
        count = updated_project_routes.len(),
        enabled,
        "Toggled all routes for project atomically"
    );
    Ok(updated_project_routes)
}

/// Probes an upstream host:port reachability with bounded timeout (100ms..=5000ms).
#[must_use]
pub fn handle_probe_backend(host: &str, port: u16, timeout_ms: Option<u64>) -> BackendProbeResult {
    let clamped_timeout = timeout_ms.unwrap_or(1500).clamp(100, 5000);
    probe_upstream_target(host, port, clamped_timeout)
}

/// Generates a preview of the candidate Caddyfile from all active routes without
/// writing secret private key material to disk.
pub fn handle_preview_caddyfile(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
) -> Result<RoutePreviewResult, AppError> {
    let route_repo = storage.route_repository();
    let active_routes: Vec<Route> = route_repo
        .list_all_routes()?
        .into_iter()
        .filter(|r| r.status == RouteStatus::Active)
        .collect();

    // Query unmanaged directives from active config to preserve them
    let inspection = provider.inspect_config_detailed(None).unwrap_or_default();
    let custom_certs = collect_custom_cert_map(
        storage,
        &active_routes,
        secret_store,
        runtime_tls_dir,
        false,
    )?;
    let generator = CaddyConfigGenerator::new();
    let caddyfile = generator.generate_caddyfile_with_custom_certs(
        &active_routes,
        &inspection.unmanaged_directives,
        &custom_certs,
    );

    let validator = CaddyConfigValidator::new();
    let validation = validator.validate(&active_routes, None)?;
    let config_hash = compute_routes_hash(&active_routes);

    Ok(RoutePreviewResult {
        active_routes_count: active_routes.len(),
        caddyfile_preview: caddyfile,
        is_valid: validation.is_valid,
        diagnostics: validation.diagnostics,
        config_hash,
    })
}

/// Applies all active routes to the Gateway Provider.
pub fn handle_apply_to_gateway(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
) -> Result<ApplyOutcome, AppError> {
    let route_repo = storage.route_repository();
    let active_routes: Vec<Route> = route_repo
        .list_all_routes()?
        .into_iter()
        .filter(|r| r.status == RouteStatus::Active)
        .collect();

    let custom_cert_pems = collect_custom_cert_pems(storage, &active_routes, secret_store)?;
    let outcome =
        provider.apply_candidate_with_custom_cert_pems(&active_routes, &custom_cert_pems)?;
    if outcome.applied {
        let _ = crate::gateway::record_storage_snapshot_if_changed(
            storage,
            provider,
            secret_store,
            runtime_tls_dir,
            "apply",
            Some("Synchronized routes with Caddy"),
        );
    }
    Ok(outcome)
}

// --- Tauri IPC Commands (async via spawn_blocking for I/O safety) ---

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_list(
    project_id: Option<String>,
    storage: tauri::State<'_, ManagedStorage>,
) -> Result<Vec<Route>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_routes(&storage, project_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_list task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_get(
    id: String,
    storage: tauri::State<'_, ManagedStorage>,
) -> Result<Option<Route>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_route(&storage, &id))
        .await
        .map_err(|e| AppError::internal(format!("routes_get task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_create(
    payload: CreateRoutePayload,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_create_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            payload,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_create task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_update(
    payload: UpdateRoutePayload,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let updated = handle_update_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            payload,
        )?;
        crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
        Ok(updated)
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_update task join error: {e}")))?
}

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_delete(
    id: String,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let route_id_for_fw = id.clone();
    let (deleted, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let deleted = handle_delete_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &id,
            auto_apply,
        )?;
        let fw_outcome = if deleted {
            let outcome =
                crate::firewall::remove_route_bound_firewall_rules(&fw, &[route_id_for_fw]);
            crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
            Some(outcome)
        } else {
            None
        };
        Ok::<_, AppError>((deleted, fw_outcome))
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_delete task join error: {e}")))??;

    if let Some(outcome) = fw_outcome {
        crate::firewall::emit_route_firewall_sync_events(&app, &outcome);
    }
    Ok(deleted)
}

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_toggle_status(
    id: String,
    enabled: bool,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let route_id_for_fw = id.clone();
    let (route, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let route = handle_toggle_route_status(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &id,
            enabled,
            auto_apply,
        )?;
        let fw_outcome =
            crate::firewall::sync_route_bound_firewall_rules(&fw, &[route_id_for_fw], enabled);
        Ok::<_, AppError>((route, fw_outcome))
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_toggle_status task join error: {e}")))??;

    crate::firewall::emit_route_firewall_sync_events(&app, &fw_outcome);
    Ok(route)
}

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_toggle_project_status(
    project_id: String,
    enabled: bool,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Vec<Route>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let (updated, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let updated = handle_toggle_project_routes(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &project_id,
            enabled,
            auto_apply,
        )?;
        let route_ids: Vec<String> = updated.iter().map(|r| r.id.to_string()).collect();
        let fw_outcome = crate::firewall::sync_route_bound_firewall_rules(&fw, &route_ids, enabled);
        Ok::<_, AppError>((updated, fw_outcome))
    })
    .await
    .map_err(|e| {
        AppError::internal(format!("routes_toggle_project_status task join error: {e}"))
    })??;

    crate::firewall::emit_route_firewall_sync_events(&app, &fw_outcome);
    Ok(updated)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_probe_backend(
    host: String,
    port: u16,
    timeout_ms: Option<u64>,
) -> Result<BackendProbeResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || Ok(handle_probe_backend(&host, port, timeout_ms)))
        .await
        .map_err(|e| {
            AppError::new(
                locops_core::domain::ErrorCode::InternalError,
                locops_core::domain::ErrorCategory::Internal,
                format!("Failed joining routes_probe_backend task: {e}"),
            )
        })?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_preview_caddyfile(
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<RoutePreviewResult, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_preview_caddyfile(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_preview_caddyfile task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn routes_apply_to_gateway(
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let outcome = handle_apply_to_gateway(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
        )?;
        if outcome.applied {
            crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_apply_to_gateway task join error: {e}")))?
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use locops_core::domain::{
        CertificateMetadata, CertificateStatus, Project, SecretRef, SecretValue,
    };
    use locops_gateway::caddy::admin_client::MockCaddyAdminClient;
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    fn setup_storage_with_project(temp_dir: &Path) -> (SqliteStorage, Project) {
        let db_path = temp_dir.join("routes_test.db");
        let backups_dir = temp_dir.join("backups");
        let storage = SqliteStorage::open(&db_path, &backups_dir).expect("open sqlite storage");
        let project = Project::new("demo-app", None, 1000).unwrap();
        storage
            .project_repository()
            .save_project(&project)
            .expect("save project");
        (storage, project)
    }

    #[test]
    fn test_preview_caddyfile_does_not_materialize_secret_keys() {
        let dir = tempdir().expect("tempdir");
        let (storage, project) = setup_storage_with_project(dir.path());
        let runtime_tls_dir = dir.path().join("runtime-tls");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();

        let sref = SecretRef::new("tls", "cert-custom-1");
        secret_store
            .set_secret(
                &sref,
                &SecretValue::from_str(
                    "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
                ),
            )
            .unwrap();

        let cert_meta = CertificateMetadata {
            id: "cert-custom-1".to_string(),
            source: CertificateSource::CustomImported,
            subject_cn: "custom.local".to_string(),
            sans: vec!["custom.local".to_string()],
            issuer: "Custom CA".to_string(),
            not_before_epoch_s: 100,
            not_after_epoch_s: 2_000_000_000,
            serial_number: "01".to_string(),
            fingerprint_sha256: "AA:BB".to_string(),
            key_algorithm: "RSA 2048".to_string(),
            is_root_ca: false,
            status: CertificateStatus::Valid,
            days_until_expiry: 365,
            in_use_by_routes: Vec::new(),
            cert_path: Some("/certs/custom.pem".to_string()),
            key_ref: Some(sref.to_uri()),
            created_at_epoch_s: 1000,
        };
        storage.certificate_repository().save(&cert_meta).unwrap();

        let mut active_route = Route::new(
            project.id,
            DomainName::parse("custom.local").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::CustomCert,
            1000,
        );
        active_route.status = RouteStatus::Active;
        storage
            .route_repository()
            .save_route(&active_route)
            .expect("save active custom cert route");

        let preview =
            handle_preview_caddyfile(&storage, &provider, &secret_store, &runtime_tls_dir)
                .expect("preview caddyfile");
        assert!(preview.is_valid);
        assert!(preview.caddyfile_preview.contains("/certs/custom.pem"));
        assert!(
            !runtime_tls_dir.exists()
                || std::fs::read_dir(&runtime_tls_dir)
                    .map(|mut d| d.next().is_none())
                    .unwrap_or(true),
            "handle_preview_caddyfile must NOT materialize private keys onto disk"
        );
    }

    #[test]
    fn test_gateway_rejection_preserves_sqlite_state_and_orphan_domain_cleanup() {
        let dir = tempdir().expect("tempdir");
        let (storage, project) = setup_storage_with_project(dir.path());
        let runtime_tls_dir = dir.path().join("runtime-tls");
        let ok_provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();

        // Create two active routes
        let r1 = handle_create_route(
            &storage,
            &ok_provider,
            &secret_store,
            &runtime_tls_dir,
            CreateRoutePayload {
                project_id: project.id.to_string(),
                domain: "one.local".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3001,
                tls_mode: Some("internal_ca".to_string()),
                websocket_support: false,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create route one");
        let r2 = handle_create_route(
            &storage,
            &ok_provider,
            &secret_store,
            &runtime_tls_dir,
            CreateRoutePayload {
                project_id: project.id.to_string(),
                domain: "two.local".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3002,
                tls_mode: Some("internal_ca".to_string()),
                websocket_support: false,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("create route two");

        // Rejecting provider fails /load
        let mut failing_client = MockCaddyAdminClient::reachable(Some("{}"));
        failing_client.set_should_fail_load(true);
        let fail_provider =
            CaddyGatewayProvider::simulated_with_admin_client(Arc::new(failing_client));

        // 1. Failed update leaves SQLite route unchanged
        assert!(handle_update_route(
            &storage,
            &fail_provider,
            &secret_store,
            &runtime_tls_dir,
            UpdateRoutePayload {
                id: r1.id.to_string(),
                project_id: None,
                domain: "renamed.local".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 9999,
                tls_mode: Some("disabled".to_string()),
                websocket_support: true,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .is_err());
        let fetched = storage
            .route_repository()
            .get_route(&r1.id)
            .unwrap()
            .unwrap();
        assert_eq!(fetched.domain.to_string(), "one.local");
        assert_eq!(fetched.target.port(), 3001);

        // 2. Failed toggle leaves status Active
        assert!(handle_toggle_route_status(
            &storage,
            &fail_provider,
            &secret_store,
            &runtime_tls_dir,
            &r1.id.to_string(),
            false,
            Some(true),
        )
        .is_err());
        assert_eq!(
            storage
                .route_repository()
                .get_route(&r1.id)
                .unwrap()
                .unwrap()
                .status,
            RouteStatus::Active
        );

        // 3. Failed delete leaves route intact
        assert!(handle_delete_route(
            &storage,
            &fail_provider,
            &secret_store,
            &runtime_tls_dir,
            &r1.id.to_string(),
            Some(true),
        )
        .is_err());
        assert!(storage
            .route_repository()
            .get_route(&r1.id)
            .unwrap()
            .is_some());

        // 4. Successful rename cleans up orphaned domain while preserving other route's domain
        handle_update_route(
            &storage,
            &ok_provider,
            &secret_store,
            &runtime_tls_dir,
            UpdateRoutePayload {
                id: r1.id.to_string(),
                project_id: None,
                domain: "one-v2.local".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3001,
                tls_mode: Some("internal_ca".to_string()),
                websocket_support: false,
                custom_headers: Vec::new(),
                auto_apply: true,
            },
        )
        .expect("successful rename");
        let domain_repo = storage.domain_repository();
        assert!(domain_repo
            .get_by_domain(&DomainName::parse("one.local").unwrap())
            .unwrap()
            .is_none());
        assert!(domain_repo
            .get_by_domain(&DomainName::parse("one-v2.local").unwrap())
            .unwrap()
            .is_some());
        assert!(domain_repo
            .get_by_domain(&DomainName::parse("two.local").unwrap())
            .unwrap()
            .is_some());

        // 5. Successful delete removes domain entry for r2 without touching one-v2.local
        assert!(handle_delete_route(
            &storage,
            &ok_provider,
            &secret_store,
            &runtime_tls_dir,
            &r2.id.to_string(),
            Some(true),
        )
        .unwrap());
        assert!(domain_repo
            .get_by_domain(&DomainName::parse("two.local").unwrap())
            .unwrap()
            .is_none());
        assert!(domain_repo
            .get_by_domain(&DomainName::parse("one-v2.local").unwrap())
            .unwrap()
            .is_some());
    }

    #[test]
    fn test_handle_toggle_project_routes_atomic() {
        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let proj = Project::new("BulkApp", None, 1_700_000_000).expect("project");
        storage
            .project_repository()
            .save_project(&proj)
            .expect("save project");

        let provider = CaddyGatewayProvider::simulated();
        let secret_store = InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tls dir");
        let tls_path = tls_dir.path().to_path_buf();

        let _r1 = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            &tls_path,
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "bulk-a.localhost".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3001,
                tls_mode: Some("internal_ca".to_string()),
                websocket_support: false,
                custom_headers: Vec::new(),
                auto_apply: false,
            },
        )
        .expect("create r1");

        let _r2 = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            &tls_path,
            CreateRoutePayload {
                project_id: proj.id.to_string(),
                domain: "bulk-b.localhost".to_string(),
                target_host: "127.0.0.1".to_string(),
                target_port: 3002,
                tls_mode: Some("internal_ca".to_string()),
                websocket_support: false,
                custom_headers: Vec::new(),
                auto_apply: false,
            },
        )
        .expect("create r2");

        let disabled = handle_toggle_project_routes(
            &storage,
            &provider,
            &secret_store,
            &tls_path,
            &proj.id.to_string(),
            false,
            Some(true),
        )
        .expect("disable all");
        assert_eq!(disabled.len(), 2);
        assert!(disabled.iter().all(|r| r.status == RouteStatus::Inactive));

        let enabled = handle_toggle_project_routes(
            &storage,
            &provider,
            &secret_store,
            &tls_path,
            &proj.id.to_string(),
            true,
            Some(true),
        )
        .expect("enable all");
        assert_eq!(enabled.len(), 2);
        assert!(enabled.iter().all(|r| r.status == RouteStatus::Active));
    }

    #[test]
    fn test_probe_backend_blocks_metadata_ip_and_clamps_timeout() {
        let res = handle_probe_backend("169.254.169.254", 80, Some(60_000));
        assert!(!res.is_reachable);
        assert!(
            res.message.contains("Refusing to probe") || res.message.contains("restricted"),
            "unexpected probe message: {}",
            res.message
        );
    }
}
