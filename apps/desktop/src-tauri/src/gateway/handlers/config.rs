use std::collections::HashMap;
use std::path::Path;

use locops_core::domain::backup::REDACTED_HEADER_PLACEHOLDER;
use locops_core::domain::config_history::{
    redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers,
};
use locops_core::domain::{
    AppError, CaddyConfigImportPreview, CaddyConfigInspection, CaddyConfigSourceFormat,
    HeaderDirection, RollbackOutcome, Route, RouteStatus,
};
use locops_core::ports::{
    ApplyOutcome, GatewayProviderPort, RouteRepositoryPort, SecretStorePort, ValidationOutcome,
};
use locops_gateway::caddy::config::redact_caddy_json_secrets;
use locops_gateway::CaddyGatewayProvider;
use locops_storage::SqliteStorage;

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

pub(super) fn extract_hosts_from_json_route_value(val: &serde_json::Value, out: &mut Vec<String>) {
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

pub(super) fn extract_hosts_from_caddy_json(raw_json: &str) -> Vec<String> {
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

pub(super) fn sanitize_raw_config_text(format: CaddyConfigSourceFormat, raw: &str) -> String {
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
