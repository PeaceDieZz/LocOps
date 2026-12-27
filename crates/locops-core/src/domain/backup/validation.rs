use std::collections::BTreeSet;
use std::net::IpAddr;

use super::types::*;
use crate::application::diagnostics_service::is_sensitive_header_name;
use crate::domain::config_history::redact_caddyfile_sensitive_headers;
use crate::domain::errors::DomainError;
use crate::domain::models::{
    normalize_project_icon, normalize_project_icon_color, DomainName, HeaderDirection, ProjectId,
    Route, RouteId, UpstreamTarget,
};

const MAX_BACKUP_PROJECTS: usize = 500;
const MAX_BACKUP_ROUTES: usize = 2_000;
const MAX_BACKUP_DOMAINS: usize = 2_000;
const MAX_BACKUP_SAVED_CONFIGS: usize = 200;
const MAX_BACKUP_CERTIFICATES: usize = 200;
const MAX_BACKUP_FIREWALL_RULES: usize = 2_000;

/// Validates a certificate ID to prevent path traversal or unsafe filenames when storing `.crt` files.
#[must_use]
pub fn is_safe_cert_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn contains_control_or_crlf(value: &str) -> bool {
    value.chars().any(|c| c.is_control())
}

/// Converts a live `Route` into a secret-redacted `BackupRouteItem`, returning any stripped sensitive
/// header secrets as `(header_name, direction, plaintext_value)` tuples for optional encrypted export.
#[must_use]
pub fn redact_route_for_backup(
    route: &Route,
) -> (BackupRouteItem, Vec<(String, HeaderDirection, String)>) {
    let mut items = Vec::with_capacity(route.custom_headers.len());
    let mut sensitive = Vec::new();

    for rule in &route.custom_headers {
        if is_sensitive_header_name(&rule.name) {
            sensitive.push((rule.name.clone(), rule.direction, rule.value.clone()));
            items.push(BackupRouteHeaderItem {
                name: rule.name.clone(),
                value: REDACTED_HEADER_PLACEHOLDER.to_string(),
                direction: rule.direction,
                redacted: true,
            });
        } else {
            items.push(BackupRouteHeaderItem {
                name: rule.name.clone(),
                value: rule.value.clone(),
                direction: rule.direction,
                redacted: false,
            });
        }
    }

    (
        BackupRouteItem {
            id: route.id.to_string(),
            project_id: route.project_id.to_string(),
            domain: route.domain.as_str().to_string(),
            target_host: route.target.host().to_string(),
            target_port: route.target.port(),
            tls_mode: route.tls_mode,
            status: route.status,
            websocket_support: route.websocket_support,
            custom_headers: items,
            created_at_epoch_s: route.created_at_epoch_s,
        },
        sensitive,
    )
}

fn redact_all_json_leaves(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => {
            *s = REDACTED_HEADER_PLACEHOLDER.to_string();
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_all_json_leaves(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                redact_all_json_leaves(v);
            }
        }
        _ => {}
    }
}

fn redact_json_value_sensitive_headers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value_sensitive_headers(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_header_name(k) {
                    redact_all_json_leaves(v);
                } else {
                    redact_json_value_sensitive_headers(v);
                }
            }
        }
        _ => {}
    }
}

/// Redacts sensitive HTTP header directives in a saved configuration profile before export.
#[must_use]
pub fn sanitize_saved_config_content_for_backup(source_format: &str, raw_content: &str) -> String {
    if source_format.eq_ignore_ascii_case("caddyfile") {
        redact_caddyfile_sensitive_headers(raw_content)
    } else if source_format.eq_ignore_ascii_case("json") {
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(raw_content) {
            redact_json_value_sensitive_headers(&mut parsed);
            serde_json::to_string_pretty(&parsed)
                .unwrap_or_else(|_| redact_caddyfile_sensitive_headers(raw_content))
        } else {
            // Fail closed on unparseable JSON saved config by masking sensitive lines instead of
            // writing unredacted plaintext secrets.
            redact_caddyfile_sensitive_headers(
                &raw_content
                    .lines()
                    .map(|line| {
                        let lower = line.to_ascii_lowercase();
                        if [
                            "authorization",
                            "cookie",
                            "token",
                            "secret",
                            "password",
                            "passwd",
                            "api_key",
                            "api-key",
                            "credential",
                            "private",
                            "bearer",
                        ]
                        .iter()
                        .any(|kw| lower.contains(kw))
                        {
                            REDACTED_HEADER_PLACEHOLDER.to_string()
                        } else {
                            line.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        }
    } else {
        raw_content.to_string()
    }
}

/// Detects whether a filesystem path is syntactically incompatible with `current_platform`.
#[must_use]
pub fn is_cross_platform_path_incompatible(
    source_platform: &str,
    current_platform: &str,
    path: &str,
) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }

    let bytes = trimmed.as_bytes();
    let looks_windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let looks_windows_unc = trimmed.starts_with("\\\\");
    let looks_posix_abs = trimmed.starts_with('/');

    if current_platform.eq_ignore_ascii_case("windows") {
        looks_posix_abs || (!source_platform.eq_ignore_ascii_case("windows") && looks_posix_abs)
    } else {
        looks_windows_drive || looks_windows_unc
    }
}

use crate::domain::models::{
    is_valid_http_header_name, is_valid_safe_header_value, is_valid_safe_target_host,
};

fn validate_backup_route_item(
    route: &BackupRouteItem,
    check_project_ref: Option<&BTreeSet<String>>,
) -> Result<(), DomainError> {
    RouteId::parse(&route.id)?;
    ProjectId::parse(&route.project_id)?;
    DomainName::parse(&route.domain)?;
    if !is_valid_safe_target_host(&route.target_host) {
        return Err(DomainError::Validation(format!(
            "Unsafe or malformed target_host '{}' on route '{}'",
            route.target_host, route.domain
        )));
    }
    UpstreamTarget::new(&route.target_host, route.target_port)?;
    if let Some(proj_ids) = check_project_ref {
        if !proj_ids.contains(&route.project_id) {
            return Err(DomainError::Validation(format!(
                "Route '{}' references missing project '{}'",
                route.domain, route.project_id
            )));
        }
    }
    for header in &route.custom_headers {
        if !is_valid_http_header_name(&header.name) || !is_valid_safe_header_value(&header.value) {
            return Err(DomainError::Validation(format!(
                "Invalid custom header '{}' on route '{}'",
                header.name, route.domain
            )));
        }
    }
    Ok(())
}

/// Validates schema version, bounds, and domain/structural constraints on an untrusted backup bundle.
pub fn validate_backup_bundle_schema(bundle: &LocOpsBackupBundle) -> Result<(), DomainError> {
    if bundle.schema_version == 0 {
        return Err(DomainError::Validation(
            "Invalid backup schema version 0".to_string(),
        ));
    }
    if bundle.schema_version > BACKUP_SCHEMA_VERSION {
        return Err(DomainError::Validation(format!(
            "Unsupported backup schema version {}; this LocOps build supports up to v{BACKUP_SCHEMA_VERSION}",
            bundle.schema_version
        )));
    }
    if bundle.app_version.trim().is_empty() || bundle.app_version.len() > 64 {
        return Err(DomainError::Validation(
            "Invalid backup app_version metadata".to_string(),
        ));
    }
    if bundle.source_platform.trim().is_empty() || bundle.source_platform.len() > 32 {
        return Err(DomainError::Validation(
            "Invalid backup source_platform metadata".to_string(),
        ));
    }
    if bundle.includes_encrypted_secrets != bundle.encrypted_secrets.is_some() {
        return Err(DomainError::Validation(
            "Inconsistent encrypted_secrets flag and envelope in backup bundle".to_string(),
        ));
    }
    if bundle.payload.projects.len() > MAX_BACKUP_PROJECTS {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum project limit ({MAX_BACKUP_PROJECTS})"
        )));
    }
    if bundle.payload.routes.len() > MAX_BACKUP_ROUTES {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum route limit ({MAX_BACKUP_ROUTES})"
        )));
    }
    if bundle.payload.domains.len() > MAX_BACKUP_DOMAINS {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum domain limit ({MAX_BACKUP_DOMAINS})"
        )));
    }
    if bundle.payload.saved_configs.len() > MAX_BACKUP_SAVED_CONFIGS {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum saved config limit ({MAX_BACKUP_SAVED_CONFIGS})"
        )));
    }
    if bundle.payload.certificates.len() > MAX_BACKUP_CERTIFICATES {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum certificate limit ({MAX_BACKUP_CERTIFICATES})"
        )));
    }
    if bundle.payload.route_firewall_rules.len() > MAX_BACKUP_FIREWALL_RULES {
        return Err(DomainError::Validation(format!(
            "Backup exceeds maximum route firewall rules limit ({MAX_BACKUP_FIREWALL_RULES})"
        )));
    }

    if let Some(ref settings) = bundle.payload.settings {
        if settings.schema_version == 0 || settings.schema_version > 2 {
            return Err(DomainError::Validation(format!(
                "Unsupported backup settings schema version {}",
                settings.schema_version
            )));
        }
        if let Some(ret) = settings.backup_retention_count {
            if !(MIN_BACKUP_RETENTION_COUNT..=MAX_BACKUP_RETENTION_COUNT).contains(&ret) {
                return Err(DomainError::Validation(format!(
                    "backup_retention_count must be between {MIN_BACKUP_RETENTION_COUNT} and {MAX_BACKUP_RETENTION_COUNT}"
                )));
            }
        }
        if settings.locale.trim().is_empty() || settings.locale.len() > 32 {
            return Err(DomainError::Validation(
                "Invalid locale identifier in backup settings".to_string(),
            ));
        }
        if settings.theme_id.trim().is_empty() || settings.theme_id.len() > 64 {
            return Err(DomainError::Validation(
                "Invalid theme_id in backup settings".to_string(),
            ));
        }
        if !matches!(settings.density.as_str(), "compact" | "comfortable") {
            return Err(DomainError::Validation(format!(
                "Unsupported UI density '{}' in backup settings",
                settings.density
            )));
        }
        if let Some(ref caddy_path) = settings.caddy_binary_path {
            if contains_control_or_crlf(caddy_path) || caddy_path.len() > 512 {
                return Err(DomainError::Validation(
                    "Invalid caddy_binary_path in backup settings".to_string(),
                ));
            }
        }
    }

    let mut project_ids = BTreeSet::new();
    for proj in &bundle.payload.projects {
        ProjectId::parse(&proj.id)?;
        if !project_ids.insert(proj.id.clone()) {
            return Err(DomainError::Validation(format!(
                "Duplicate project id '{}' in backup bundle",
                proj.id
            )));
        }
        if proj.name.trim().is_empty() || proj.name.chars().count() > 120 {
            return Err(DomainError::Validation(format!(
                "Invalid project name '{}' in backup bundle",
                proj.name
            )));
        }
        normalize_project_icon(Some(&proj.icon))?;
        normalize_project_icon_color(Some(&proj.icon_color))?;
        if let Some(ref root_path) = proj.root_path {
            if contains_control_or_crlf(root_path) || root_path.len() > 1024 {
                return Err(DomainError::Validation(format!(
                    "Invalid project root_path in backup for '{}'",
                    proj.name
                )));
            }
        }
    }

    let mut route_ids = BTreeSet::new();
    let mut route_domains = BTreeSet::new();
    for route in &bundle.payload.routes {
        if !route_ids.insert(route.id.clone()) {
            return Err(DomainError::Validation(format!(
                "Duplicate route id '{}' in backup bundle",
                route.id
            )));
        }
        let parsed_domain = DomainName::parse(&route.domain)?;
        if !route_domains.insert(parsed_domain.as_str().to_string()) {
            return Err(DomainError::Validation(format!(
                "Duplicate route domain '{}' in backup bundle",
                route.domain
            )));
        }
        validate_backup_route_item(route, Some(&project_ids))?;
    }

    let mut domains_seen = BTreeSet::new();
    for dom in &bundle.payload.domains {
        let parsed = DomainName::parse(&dom.domain)?;
        if !domains_seen.insert(parsed.as_str().to_string()) {
            return Err(DomainError::Validation(format!(
                "Duplicate domain '{}' in backup bundle",
                dom.domain
            )));
        }
        if let Some(ref ip_str) = dom.expected_ip {
            if !ip_str.trim().is_empty() {
                ip_str.trim().parse::<IpAddr>().map_err(|_| {
                    DomainError::Validation(format!(
                        "Invalid expected_ip '{ip_str}' for domain '{}'",
                        dom.domain
                    ))
                })?;
            }
        }
        if let Some(ref rid) = dom.assigned_route_id {
            RouteId::parse(rid)?;
        }
        if let Some(ref pid) = dom.assigned_project_id {
            ProjectId::parse(pid)?;
        }
    }

    for cfg in &bundle.payload.saved_configs {
        if !is_safe_cert_id(&cfg.id) {
            return Err(DomainError::Validation(format!(
                "Invalid saved config id '{}' in backup bundle",
                cfg.id
            )));
        }
        if cfg.name.trim().is_empty() || cfg.name.chars().count() > 80 {
            return Err(DomainError::Validation(format!(
                "Invalid saved config name '{}' in backup bundle",
                cfg.name
            )));
        }
        if !matches!(
            cfg.source_format.to_ascii_lowercase().as_str(),
            "caddyfile" | "json"
        ) {
            return Err(DomainError::Validation(format!(
                "Unsupported saved config format '{}' in backup bundle",
                cfg.source_format
            )));
        }
        if cfg.raw_content.trim().is_empty() || cfg.raw_content.len() > 1_048_576 {
            return Err(DomainError::Validation(format!(
                "Invalid raw_content size in saved config '{}'",
                cfg.name
            )));
        }
        if cfg.routes.len() > MAX_BACKUP_ROUTES {
            return Err(DomainError::Validation(format!(
                "Saved config '{}' exceeds maximum route limit",
                cfg.name
            )));
        }
        for sr in &cfg.routes {
            validate_backup_route_item(sr, None)?;
        }
        for dir in &cfg.preserved_directives {
            if dir.len() > 16_384 || contains_control_or_crlf(dir) {
                return Err(DomainError::Validation(format!(
                    "Invalid preserved directive in saved config '{}'",
                    cfg.name
                )));
            }
        }
    }

    for cert in &bundle.payload.certificates {
        if !is_safe_cert_id(&cert.id) {
            return Err(DomainError::Validation(format!(
                "Invalid certificate id '{}' in backup bundle",
                cert.id
            )));
        }
        if cert.subject_cn.trim().is_empty() || contains_control_or_crlf(&cert.subject_cn) {
            return Err(DomainError::Validation(format!(
                "Invalid certificate subject_cn for '{}'",
                cert.id
            )));
        }
        if cert.fingerprint_sha256.trim().is_empty()
            || contains_control_or_crlf(&cert.fingerprint_sha256)
        {
            return Err(DomainError::Validation(format!(
                "Invalid certificate fingerprint for '{}'",
                cert.id
            )));
        }
        let trimmed_pem = cert.certificate_pem.trim();
        if !trimmed_pem.starts_with("-----BEGIN CERTIFICATE-----")
            || !trimmed_pem.ends_with("-----END CERTIFICATE-----")
            || trimmed_pem.matches("-----BEGIN ").count() != 1
            || trimmed_pem.matches("-----END ").count() != 1
        {
            return Err(DomainError::Validation(format!(
                "Invalid public PEM certificate body for '{}'",
                cert.id
            )));
        }
    }

    let mut fw_rule_ids = BTreeSet::new();
    for fw in &bundle.payload.route_firewall_rules {
        let rid = fw.rule_id.trim();
        if rid.is_empty() || rid.len() > 128 || contains_control_or_crlf(rid) {
            return Err(DomainError::Validation(format!(
                "Invalid firewall rule_id '{}' in backup bundle",
                fw.rule_id
            )));
        }
        if !fw_rule_ids.insert(rid.to_string()) {
            return Err(DomainError::Validation(format!(
                "Duplicate firewall rule_id '{}' in backup bundle",
                fw.rule_id
            )));
        }
        RouteId::parse(&fw.route_id)?;
        if fw.port == 0 {
            return Err(DomainError::Validation(format!(
                "Invalid port 0 in firewall rule '{}'",
                fw.rule_id
            )));
        }
        if fw.display_name.trim().is_empty()
            || fw.display_name.chars().count() > 200
            || contains_control_or_crlf(&fw.display_name)
        {
            return Err(DomainError::Validation(format!(
                "Invalid display_name in firewall rule '{}'",
                fw.rule_id
            )));
        }
        if fw.remote_ips.len() > 64 {
            return Err(DomainError::Validation(format!(
                "Too many remote_ips in firewall rule '{}'",
                fw.rule_id
            )));
        }
        for ip in &fw.remote_ips {
            if ip.trim().is_empty() || ip.len() > 64 || contains_control_or_crlf(ip) {
                return Err(DomainError::Validation(format!(
                    "Invalid remote IP entry '{ip}' in firewall rule '{}'",
                    fw.rule_id
                )));
            }
        }
    }

    Ok(())
}
