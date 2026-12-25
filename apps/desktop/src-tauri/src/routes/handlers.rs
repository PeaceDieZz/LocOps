//! Reverse-proxy route IPC command handlers, validation, backend probing, and Gateway synchronization.

use std::collections::HashMap;
use std::path::Path;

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

use locops_core::current_epoch_s;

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

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
