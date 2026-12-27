use std::path::Path;

use zeroize::Zeroizing;

use locops_core::current_epoch_s;
use locops_core::domain::backup::{
    is_safe_cert_id, redact_route_for_backup, sanitize_saved_config_content_for_backup,
    BackupCertificateItem, BackupDomainItem, BackupPayload, BackupProjectItem,
    BackupSavedConfigItem, LocOpsBackupBundle, BACKUP_SCHEMA_VERSION,
};
use locops_core::domain::config_history::RouteFirewallRuleSnapshot;
use locops_core::domain::{AppError, CertificateSource, SecretRef, SECRET_URI_SCHEME};
use locops_core::ports::{
    CertificateRepositoryPort, DomainRepositoryPort, ProjectRepositoryPort, RouteRepositoryPort,
    SecretStorePort,
};
use locops_gateway::caddy::config::compute_raw_payload_hash;
use locops_secrets::{
    compute_canonical_payload_sha256, encrypt_backup_secrets, validate_backup_passphrase,
    BackupRouteHeaderSecret, BackupSecretsPayload, BackupTlsKeySecret,
};
use locops_storage::SqliteStorage;

use crate::paths::AppPaths;
use crate::settings::handle_settings_get;

use super::io::{
    current_platform_name, read_confined_certificate_pem, settings_to_snapshot,
    write_atomic_backup_file,
};
use super::types::{BackupExportOutcome, BackupExportRequest};

/// Builds a secret-safe `LocOpsBackupBundle` (with optional encrypted secret envelope).
pub fn handle_build_backup_bundle(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    request: &BackupExportRequest,
) -> Result<LocOpsBackupBundle, AppError> {
    handle_build_backup_bundle_with_firewall(storage, paths, secret_store, request, &[])
}

/// Builds a secret-safe `LocOpsBackupBundle` including route-bound firewall rules.
pub fn handle_build_backup_bundle_with_firewall(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    request: &BackupExportRequest,
    route_firewall_rules: &[RouteFirewallRuleSnapshot],
) -> Result<LocOpsBackupBundle, AppError> {
    let passphrase_opt = request
        .passphrase
        .as_deref()
        .map(|s| Zeroizing::new(s.to_string()));

    if request.include_encrypted_secrets {
        let pass = passphrase_opt.as_deref().map(String::as_str).unwrap_or("");
        validate_backup_passphrase(pass)?;
    }

    let mut payload = BackupPayload::default();
    let mut secrets = BackupSecretsPayload::default();

    if request.sections.include_settings {
        let current = handle_settings_get(paths)?;
        payload.settings = Some(settings_to_snapshot(&current));
    }

    if request.sections.include_managed_config {
        let projects = storage.project_repository().list_projects()?;
        payload.projects = projects
            .into_iter()
            .map(|p| BackupProjectItem {
                id: p.id.to_string(),
                name: p.name,
                root_path: p.root_path,
                icon: p.icon,
                icon_color: p.icon_color,
                sort_order: p.sort_order,
                created_at_epoch_s: p.created_at_epoch_s,
            })
            .collect();

        let routes = storage.route_repository().list_all_routes()?;
        for route in &routes {
            let (item, sensitive) = redact_route_for_backup(route);
            if request.include_encrypted_secrets {
                for (name, direction, value) in sensitive {
                    secrets
                        .sensitive_route_headers
                        .push(BackupRouteHeaderSecret {
                            route_id: item.id.clone(),
                            header_name: name,
                            direction,
                            value,
                        });
                }
            }
            payload.routes.push(item);
        }

        let domains = storage.domain_repository().list_all()?;
        payload.domains = domains
            .into_iter()
            .map(|d| BackupDomainItem {
                domain: d.domain.as_str().to_string(),
                kind: d.kind,
                expected_ip: d.expected_ip.map(|ip| ip.to_string()),
                assigned_route_id: d.assigned_route_id.map(|id| id.to_string()),
                assigned_project_id: d.assigned_project_id.map(|id| id.to_string()),
                notes: d.notes,
                created_at_epoch_s: d.created_at_epoch_s,
            })
            .collect();
        payload.route_firewall_rules = route_firewall_rules.to_vec();
    }

    if request.sections.include_saved_configs {
        let saved_repo = storage.gateway_saved_config_repository();
        let summaries = saved_repo.list_configs()?;
        for summary in summaries {
            if let Some(entry) = saved_repo.get_config(&summary.id)? {
                let redacted_routes = entry
                    .routes
                    .iter()
                    .map(|r| redact_route_for_backup(r).0)
                    .collect();
                let sanitized_content = sanitize_saved_config_content_for_backup(
                    &entry.source_format,
                    &entry.raw_content,
                );
                let config_hash = if sanitized_content == entry.raw_content {
                    entry.config_hash
                } else {
                    compute_raw_payload_hash(&entry.source_format, &sanitized_content)
                };

                payload.saved_configs.push(BackupSavedConfigItem {
                    id: entry.id,
                    name: entry.name,
                    description: entry.description,
                    source_format: entry.source_format,
                    raw_content: sanitized_content,
                    routes: redacted_routes,
                    preserved_directives: entry.preserved_directives,
                    config_hash,
                    created_at_epoch_s: entry.created_at_epoch_s,
                    updated_at_epoch_s: entry.updated_at_epoch_s,
                });
            }
        }
    }

    if request.sections.include_certificates {
        let certs_dir = paths.certificates_dir();
        let certs = storage.certificate_repository().list_all()?;
        for cert in certs {
            if cert.source != CertificateSource::CustomImported || !is_safe_cert_id(&cert.id) {
                continue;
            }
            let Some(pem) = read_confined_certificate_pem(&cert, &certs_dir) else {
                continue;
            };

            let mut has_encrypted_private_key = false;
            if request.include_encrypted_secrets {
                if let Some(ref key_ref) = cert.key_ref {
                    if key_ref.starts_with(SECRET_URI_SCHEME) {
                        if let Ok(secret_ref) = SecretRef::from_uri(key_ref) {
                            if let Ok(Some(secret)) = secret_store.get_secret(&secret_ref) {
                                if let Ok(key_str) = std::str::from_utf8(secret.expose_bytes()) {
                                    secrets.tls_private_keys.push(BackupTlsKeySecret {
                                        cert_id: cert.id.clone(),
                                        fingerprint_sha256: cert.fingerprint_sha256.clone(),
                                        private_key_pem: key_str.to_string(),
                                    });
                                    has_encrypted_private_key = true;
                                }
                            }
                        }
                    }
                }
            }

            payload.certificates.push(BackupCertificateItem {
                id: cert.id,
                subject_cn: cert.subject_cn,
                sans: cert.sans,
                issuer: cert.issuer,
                not_before_epoch_s: cert.not_before_epoch_s,
                not_after_epoch_s: cert.not_after_epoch_s,
                serial_number: cert.serial_number,
                fingerprint_sha256: cert.fingerprint_sha256,
                key_algorithm: cert.key_algorithm,
                certificate_pem: pem,
                has_encrypted_private_key,
                created_at_epoch_s: cert.created_at_epoch_s,
            });
        }
    }

    let created_at_epoch_s = current_epoch_s();
    let payload_sha256 = compute_canonical_payload_sha256(&payload)?;
    let encrypted_secrets = if request.include_encrypted_secrets {
        let pass = passphrase_opt.as_deref().map(String::as_str).unwrap_or("");
        Some(encrypt_backup_secrets(
            &secrets,
            pass,
            BACKUP_SCHEMA_VERSION,
            created_at_epoch_s,
        )?)
    } else {
        None
    };

    Ok(LocOpsBackupBundle {
        schema_version: BACKUP_SCHEMA_VERSION,
        app_version: crate::app_version().to_string(),
        created_at_epoch_s,
        source_platform: current_platform_name().to_string(),
        includes_encrypted_secrets: request.include_encrypted_secrets,
        payload_sha256,
        payload,
        encrypted_secrets,
    })
}

/// Exports a built backup bundle to `target_path` atomically and returns export statistics.
pub fn handle_export_backup_to_path(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    request: &BackupExportRequest,
    target_path: &Path,
) -> Result<BackupExportOutcome, AppError> {
    let bundle = handle_build_backup_bundle(storage, paths, secret_store, request)?;
    let json = serde_json::to_vec_pretty(&bundle)
        .map_err(|e| AppError::internal(format!("Failed serializing backup bundle: {e}")))?;

    write_atomic_backup_file(target_path, &json)?;

    Ok(BackupExportOutcome {
        saved_path: target_path.to_string_lossy().to_string(),
        byte_size: json.len(),
        includes_encrypted_secrets: bundle.includes_encrypted_secrets,
        projects_count: bundle.payload.projects.len(),
        routes_count: bundle.payload.routes.len(),
        domains_count: bundle.payload.domains.len(),
        saved_configs_count: bundle.payload.saved_configs.len(),
        certificates_count: bundle.payload.certificates.len(),
        encrypted_tls_keys_count: bundle
            .encrypted_secrets
            .as_ref()
            .map_or(0, |e| e.tls_key_count),
        encrypted_headers_count: bundle
            .encrypted_secrets
            .as_ref()
            .map_or(0, |e| e.sensitive_header_count),
    })
}
