use std::collections::BTreeSet;
use std::path::Path;

use zeroize::Zeroizing;

use locops_core::domain::backup::{
    build_backup_import_preview, BackupImportPreview, BackupPreviewInput, BackupRestoreMode,
    BackupRestoreSections,
};
use locops_core::domain::{AppError, CertificateSource, Route, RouteStatus};
use locops_core::ports::{
    CertificateRepositoryPort, DomainRepositoryPort, ProjectRepositoryPort, RouteRepositoryPort,
    SecretStorePort,
};
use locops_storage::SqliteStorage;

use crate::paths::AppPaths;
use crate::routes::collect_custom_cert_map;
use crate::settings::handle_settings_get;

use super::io::{
    current_platform_name, decrypt_optional_secrets, header_secret_map_from_payload,
    parse_and_verify_bundle_bytes, settings_to_snapshot,
};
use super::types::BackupGatewayApplier;

/// Pure read-only handler computing a full `BackupImportPreview` from validated JSON bytes.
#[allow(clippy::too_many_arguments)]
pub fn handle_preview_backup_bytes(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    gateway_applier: &dyn BackupGatewayApplier,
    bytes: &[u8],
    restore_mode: BackupRestoreMode,
    sections: BackupRestoreSections,
    passphrase: Option<&str>,
) -> Result<BackupImportPreview, AppError> {
    handle_preview_backup_bytes_with_firewall(
        storage,
        paths,
        secret_store,
        gateway_applier,
        bytes,
        restore_mode,
        sections,
        passphrase,
        &BTreeSet::new(),
    )
}

/// Pure read-only handler computing a full `BackupImportPreview` with known route firewall rule IDs.
#[allow(clippy::too_many_arguments)]
pub fn handle_preview_backup_bytes_with_firewall(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    gateway_applier: &dyn BackupGatewayApplier,
    bytes: &[u8],
    restore_mode: BackupRestoreMode,
    sections: BackupRestoreSections,
    passphrase: Option<&str>,
    existing_firewall_rule_ids: &BTreeSet<String>,
) -> Result<BackupImportPreview, AppError> {
    let (bundle, integrity_valid) = parse_and_verify_bundle_bytes(bytes)?;
    let pass_guard = passphrase.map(|s| Zeroizing::new(s.to_string()));
    let (decrypted_secrets, passphrase_error) =
        decrypt_optional_secrets(&bundle, pass_guard.as_deref().map(String::as_str));
    let decrypted_header_map = decrypted_secrets
        .as_ref()
        .map(header_secret_map_from_payload);

    let current_settings = settings_to_snapshot(&handle_settings_get(paths)?);
    let current_projects = storage.project_repository().list_projects()?;
    let current_routes = storage.route_repository().list_all_routes()?;
    let current_domains = storage.domain_repository().list_all()?;

    let active_routes: Vec<Route> = current_routes
        .iter()
        .filter(|r| r.status == RouteStatus::Active)
        .cloned()
        .collect();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let current_custom_certs = collect_custom_cert_map(
        storage,
        &active_routes,
        secret_store,
        &runtime_tls_dir,
        false,
    )?;
    let current_caddyfile = gateway_applier.render_caddyfile(&active_routes, &current_custom_certs);

    let existing_saved_config_ids: BTreeSet<String> = storage
        .gateway_saved_config_repository()
        .list_configs()?
        .into_iter()
        .map(|c| c.id)
        .collect();

    let existing_custom_cert_fingerprints: BTreeSet<String> = storage
        .certificate_repository()
        .list_all()?
        .into_iter()
        .filter(|c| c.source == CertificateSource::CustomImported)
        .map(|c| c.fingerprint_sha256)
        .collect();

    let mut missing_root_paths = Vec::new();
    for p in &bundle.payload.projects {
        if let Some(ref rp) = p.root_path {
            let trimmed = rp.trim();
            if !trimmed.is_empty() && !Path::new(trimmed).exists() {
                missing_root_paths.push(trimmed.to_string());
            }
        }
    }

    let candidate_caddyfile_fn = |routes: &[Route]| {
        let act: Vec<Route> = routes
            .iter()
            .filter(|r| r.status == RouteStatus::Active)
            .cloned()
            .collect();
        gateway_applier.render_caddyfile(&act, &current_custom_certs)
    };

    Ok(build_backup_import_preview(BackupPreviewInput {
        bundle: &bundle,
        integrity_valid,
        current_platform: current_platform_name(),
        restore_mode,
        sections,
        current_settings: &current_settings,
        current_projects: &current_projects,
        current_routes: &current_routes,
        current_domains: &current_domains,
        current_caddyfile: &current_caddyfile,
        candidate_caddyfile_fn: &candidate_caddyfile_fn,
        existing_saved_config_ids: &existing_saved_config_ids,
        existing_custom_cert_fingerprints: &existing_custom_cert_fingerprints,
        existing_firewall_rule_ids,
        missing_project_root_paths: &missing_root_paths,
        decrypted_headers: decrypted_header_map.as_ref(),
        unlocked_tls_keys_count: decrypted_secrets
            .as_ref()
            .map_or(0, |s| s.tls_private_keys.len()),
        unlocked_sensitive_headers_count: decrypted_secrets
            .as_ref()
            .map_or(0, |s| s.sensitive_route_headers.len()),
        passphrase_error,
    }))
}
