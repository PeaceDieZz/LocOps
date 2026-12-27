use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use locops_core::domain::backup::REDACTED_HEADER_PLACEHOLDER;
use locops_core::domain::{
    AdminApiStatus, AppError, CaddyConfigImportPreview, CaddyConfigSourceFormat, HeaderDirection,
    Route, RouteStatus,
};
use locops_core::ports::{
    GatewayProviderPort, RouteRepositoryPort, SecretStorePort, ValidationOutcome,
};
use locops_gateway::caddy::config::{
    compute_raw_payload_hash, compute_routes_state_hash, generate_caddy_json,
};
use locops_gateway::CaddyGatewayProvider;
use locops_storage::{GatewaySavedConfigEntry, SqliteStorage};

use super::config::{hydrate_redacted_route_headers, sanitize_raw_config_text};
use super::snapshots::{record_storage_snapshot_if_changed, SnapshotRollbackOutcome};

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
