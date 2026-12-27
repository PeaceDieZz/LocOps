use std::path::Path;

use serde::{Deserialize, Serialize};

use locops_core::domain::config_history::{
    compute_config_diff, redact_caddyfile_sensitive_headers, ConfigDiffMeta, ConfigDiffReport,
    ManagedStateSnapshot, RouteFirewallRuleSnapshot,
};
use locops_core::domain::{AdminApiStatus, AppError, Route, RouteStatus};
use locops_core::ports::{
    DomainRepositoryPort, FirewallDiscoveryPort, FirewallManagerPort, GatewayProviderPort,
    ProjectRepositoryPort, RouteRepositoryPort, SecretStorePort,
};
use locops_gateway::caddy::config::compute_routes_state_hash;
use locops_gateway::CaddyGatewayProvider;
use locops_storage::{GatewayConfigSnapshotEntry, GatewayConfigSnapshotSummary, SqliteStorage};

use super::config::hydrate_redacted_route_headers;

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
