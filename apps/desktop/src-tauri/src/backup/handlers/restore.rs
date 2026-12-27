use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use zeroize::Zeroizing;

use locops_core::application::firewall_service::FirewallService;
use locops_core::current_epoch_s;
use locops_core::domain::backup::{
    compute_settings_diff, is_safe_cert_id, materialize_imported_domains,
    materialize_imported_projects, materialize_imported_routes, BackupCompatibilityWarning,
    BackupRestoreMode, BackupRestoreOutcome, BackupRestoreSections, BackupWarningCode,
    BackupWarningSeverity,
};
use locops_core::domain::config_history::RouteFirewallRuleSnapshot;
use locops_core::domain::{
    AppError, CertificateMetadata, CertificateSource, Route, RouteStatus, SecretRef, SecretValue,
    SECRET_URI_SCHEME,
};
use locops_core::ports::{
    CertificateRepositoryPort, DomainRepositoryPort, FirewallDiscoveryPort, FirewallManagerPort,
    ProjectRepositoryPort, RouteRepositoryPort, SecretStorePort,
};
use locops_platform::{parse_pem_certificate, validate_key_pem};
use locops_storage::{
    prune_automatic_backups, BackupRestoreTxSpec, GatewaySavedConfigEntry, SqliteStorage,
};

use crate::paths::AppPaths;
use crate::routes::collect_custom_cert_map;
use crate::settings::{
    handle_settings_get, handle_settings_update, validate_settings, AppSettings,
};

use super::io::{
    current_platform_name, decrypt_optional_secrets, header_secret_map_from_payload,
    parse_and_verify_bundle_bytes, settings_to_snapshot, snapshot_to_settings,
    write_atomic_certificate_pem,
};
use super::types::BackupGatewayApplier;

struct CapturedPreRestoreState {
    settings_existed: bool,
    settings: AppSettings,
    projects: Vec<locops_core::domain::Project>,
    routes: Vec<Route>,
    domains: Vec<locops_core::domain::DomainRegistryEntry>,
    saved_configs: Vec<GatewaySavedConfigEntry>,
    custom_certs: Vec<CertificateMetadata>,
    cert_files: HashMap<PathBuf, Option<Vec<u8>>>,
    cert_secrets: HashMap<String, Option<Zeroizing<Vec<u8>>>>,
}

fn capture_pre_restore_state(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    imported_cert_ids: &[String],
) -> Result<CapturedPreRestoreState, AppError> {
    let settings_existed = paths.settings_path().exists();
    let settings = handle_settings_get(paths)?;
    let projects = storage.project_repository().list_projects()?;
    let routes = storage.route_repository().list_all_routes()?;
    let domains = storage.domain_repository().list_all()?;

    let saved_repo = storage.gateway_saved_config_repository();
    let mut saved_configs = Vec::new();
    for s in saved_repo.list_configs()? {
        if let Some(entry) = saved_repo.get_config(&s.id)? {
            saved_configs.push(entry);
        }
    }

    let custom_certs: Vec<CertificateMetadata> = storage
        .certificate_repository()
        .list_all()?
        .into_iter()
        .filter(|c| c.source == CertificateSource::CustomImported)
        .collect();

    let certs_dir = paths.certificates_dir();
    let mut cert_files = HashMap::new();
    let mut cert_secrets = HashMap::new();

    for cert in &custom_certs {
        if let Some(ref p) = cert.cert_path {
            let pb = PathBuf::from(p);
            let existing_bytes = fs::read(&pb).ok();
            cert_files.insert(pb, existing_bytes);
        }
        if let Some(ref kr) = cert.key_ref {
            if kr.starts_with(SECRET_URI_SCHEME) {
                if let Ok(sr) = SecretRef::from_uri(kr) {
                    let prev_val = secret_store
                        .get_secret(&sr)
                        .ok()
                        .flatten()
                        .map(|v| Zeroizing::new(v.expose_bytes().to_vec()));
                    cert_secrets.insert(cert.id.clone(), prev_val);
                }
            }
        }
    }

    for imp_id in imported_cert_ids {
        if is_safe_cert_id(imp_id) {
            let target_file = certs_dir.join(format!("{imp_id}.crt"));
            cert_files
                .entry(target_file.clone())
                .or_insert_with(|| fs::read(&target_file).ok());
            cert_secrets.entry(imp_id.clone()).or_insert_with(|| {
                let sr = SecretRef::new("tls", imp_id);
                secret_store
                    .get_secret(&sr)
                    .ok()
                    .flatten()
                    .map(|v| Zeroizing::new(v.expose_bytes().to_vec()))
            });
        }
    }

    Ok(CapturedPreRestoreState {
        settings_existed,
        settings,
        projects,
        routes,
        domains,
        saved_configs,
        custom_certs,
        cert_files,
        cert_secrets,
    })
}

fn rollback_pre_restore_state(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    prev: &CapturedPreRestoreState,
) -> Result<(), AppError> {
    storage.apply_backup_restore_tx(&BackupRestoreTxSpec {
        mode: BackupRestoreMode::Replace,
        restore_managed_config: true,
        projects: &prev.projects,
        routes: &prev.routes,
        domains: &prev.domains,
        restore_saved_configs: true,
        saved_configs: &prev.saved_configs,
        restore_certificates: true,
        certificates: &prev.custom_certs,
    })?;

    if prev.settings_existed {
        handle_settings_update(paths, prev.settings.clone())?;
    } else if paths.settings_path().exists() {
        let _ = fs::remove_file(paths.settings_path());
    }

    for (path, bytes_opt) in &prev.cert_files {
        match bytes_opt {
            Some(bytes) => {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    write_atomic_certificate_pem(path, text)?;
                }
            }
            None => {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    for (cert_id, secret_opt) in &prev.cert_secrets {
        let sr = SecretRef::new("tls", cert_id);
        match secret_opt {
            Some(bytes) => {
                secret_store.set_secret(&sr, &SecretValue::from_bytes(bytes.to_vec()))?;
            }
            None => {
                let _ = secret_store.delete_secret(&sr);
            }
        }
    }

    Ok(())
}

/// Atomically restores validated backup bytes with pre-restore backup + snapshot + full rollback on error.
#[allow(clippy::too_many_arguments)]
pub fn handle_apply_backup_bytes(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    gateway_applier: &dyn BackupGatewayApplier,
    bytes: &[u8],
    restore_mode: BackupRestoreMode,
    sections: BackupRestoreSections,
    passphrase: Option<&str>,
) -> Result<BackupRestoreOutcome, AppError> {
    let (outcome, _) = handle_apply_backup_bytes_with_firewall::<
        locops_platform::NativeFirewallManager,
        locops_platform::NativeFirewallDiscovery,
    >(
        storage,
        paths,
        secret_store,
        gateway_applier,
        bytes,
        restore_mode,
        sections,
        passphrase,
        None,
    )?;
    Ok(outcome)
}

/// Atomically restores validated backup bytes and optionally restores missing route-bound firewall rules.
#[allow(clippy::too_many_arguments)]
pub fn handle_apply_backup_bytes_with_firewall<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    gateway_applier: &dyn BackupGatewayApplier,
    bytes: &[u8],
    restore_mode: BackupRestoreMode,
    sections: BackupRestoreSections,
    passphrase: Option<&str>,
    firewall_service: Option<&FirewallService<M, D>>,
) -> Result<
    (
        BackupRestoreOutcome,
        Option<crate::firewall::RouteFirewallSyncOutcome>,
    ),
    AppError,
> {
    let (bundle, integrity_valid) = parse_and_verify_bundle_bytes(bytes)?;
    if !integrity_valid {
        return Err(AppError::validation(
            "Backup payload SHA-256 verification failed; aborting restore",
        ));
    }

    let pass_guard = passphrase.map(|s| Zeroizing::new(s.to_string()));
    let (decrypted_secrets, passphrase_error) =
        decrypt_optional_secrets(&bundle, pass_guard.as_deref().map(String::as_str));
    if bundle.includes_encrypted_secrets && sections.restore_secrets {
        if let Some(err_msg) = passphrase_error {
            return Err(AppError::validation(err_msg));
        }
    }
    let decrypted_header_map = decrypted_secrets
        .as_ref()
        .map(header_secret_map_from_payload);

    let mut warnings = Vec::new();
    let current_platform = current_platform_name();
    if !bundle
        .source_platform
        .eq_ignore_ascii_case(current_platform)
    {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Info,
            code: BackupWarningCode::CrossPlatformMigration,
            message: format!(
                "Restored backup created on '{}' onto '{}'.",
                bundle.source_platform, current_platform
            ),
            subject: Some(bundle.source_platform.clone()),
        });
    }

    // Pre-validate candidate Settings BEFORE touching DB or disk
    let candidate_settings_opt = if sections.restore_settings {
        if let Some(ref imported_settings) = bundle.payload.settings {
            let current_snap = settings_to_snapshot(&handle_settings_get(paths)?);
            let (normalized_snap, _, cleared) = compute_settings_diff(
                &current_snap,
                imported_settings,
                &bundle.source_platform,
                current_platform,
            );
            if cleared {
                warnings.push(BackupCompatibilityWarning {
                    severity: BackupWarningSeverity::Warning,
                    code: BackupWarningCode::CaddyBinaryPathCleared,
                    message: "Cleared source caddy_binary_path due to OS difference.".to_string(),
                    subject: imported_settings.caddy_binary_path.clone(),
                });
            }
            let app_settings = snapshot_to_settings(&normalized_snap);
            validate_settings(&app_settings)?;
            Some(app_settings)
        } else {
            None
        }
    } else {
        None
    };

    // Pre-validate candidate Certificates & Decrypted TLS Private Keys BEFORE mutating anything
    let mut tls_key_by_cert_id: HashMap<String, (String, Zeroizing<String>)> = HashMap::new();
    if let Some(ref ds) = decrypted_secrets {
        if sections.restore_secrets {
            for tk in &ds.tls_private_keys {
                if !is_safe_cert_id(&tk.cert_id) {
                    return Err(AppError::validation(format!(
                        "Unsafe cert_id '{}' in encrypted secrets",
                        tk.cert_id
                    )));
                }
                validate_key_pem(tk.private_key_pem.trim())?;
                tls_key_by_cert_id.insert(
                    tk.cert_id.clone(),
                    (
                        tk.fingerprint_sha256.clone(),
                        Zeroizing::new(tk.private_key_pem.clone()),
                    ),
                );
            }
        }
    }

    let certs_dir = paths.certificates_dir();
    let mut candidate_certs = Vec::new();
    let mut cert_pems_to_write: Vec<(PathBuf, String)> = Vec::new();
    let mut cert_ids_in_payload: HashSet<String> = HashSet::new();
    if sections.restore_certificates {
        for item in &bundle.payload.certificates {
            if !is_safe_cert_id(&item.id) {
                return Err(AppError::validation(format!(
                    "Unsafe certificate ID '{}'",
                    item.id
                )));
            }
            let mut parsed = parse_pem_certificate(
                item.certificate_pem.trim(),
                CertificateSource::CustomImported,
            )?;
            if !item
                .fingerprint_sha256
                .eq_ignore_ascii_case(&parsed.fingerprint_sha256)
            {
                return Err(AppError::validation(format!(
                    "Certificate '{}' fingerprint metadata does not match X.509 PEM contents",
                    item.id
                )));
            }
            parsed.id = item.id.clone();
            let cert_file = certs_dir.join(format!("{}.crt", item.id));
            parsed.cert_path = Some(cert_file.display().to_string());
            parsed.created_at_epoch_s = item.created_at_epoch_s;

            if let Some((key_fp, _)) = tls_key_by_cert_id.get(&item.id) {
                if !key_fp.eq_ignore_ascii_case(&parsed.fingerprint_sha256) {
                    return Err(AppError::validation(format!(
                        "Encrypted TLS private key fingerprint mismatch for certificate '{}'",
                        item.id
                    )));
                }
                let sr = SecretRef::new("tls", &item.id)
                    .with_description(format!("TLS private key for {}", parsed.subject_cn));
                parsed.key_ref = Some(sr.to_uri());
            } else {
                parsed.key_ref = None;
                warnings.push(BackupCompatibilityWarning {
                    severity: BackupWarningSeverity::Warning,
                    code: BackupWarningCode::CertificateMissingPrivateKey,
                    message: format!(
                        "Certificate '{}' restored without private key.",
                        parsed.subject_cn
                    ),
                    subject: Some(parsed.subject_cn.clone()),
                });
            }

            cert_ids_in_payload.insert(item.id.clone());
            cert_pems_to_write.push((cert_file, item.certificate_pem.trim().to_string()));
            candidate_certs.push(parsed);
        }
    }

    // Fail closed if decrypted secrets include orphan TLS private keys that do not correspond
    // to any restored certificate (prevents untracked SecretStore writes on rollback).
    if sections.restore_secrets && !tls_key_by_cert_id.is_empty() {
        for orphan_id in tls_key_by_cert_id.keys() {
            if !sections.restore_certificates || !cert_ids_in_payload.contains(orphan_id) {
                return Err(AppError::validation(format!(
                    "Encrypted secrets contain orphan TLS private key '{}' not matching restored certificates",
                    orphan_id
                )));
            }
        }
    }

    // Prepare managed config entities
    let imported_projects = if sections.restore_managed_config {
        materialize_imported_projects(&bundle.payload.projects)
    } else {
        Vec::new()
    };

    let existing_routes = storage.route_repository().list_all_routes()?;
    let (imported_routes, skipped_redacted) = if sections.restore_managed_config {
        materialize_imported_routes(
            &bundle.payload.routes,
            &existing_routes,
            restore_mode,
            if sections.restore_secrets {
                decrypted_header_map.as_ref()
            } else {
                None
            },
        )
    } else {
        (Vec::new(), 0)
    };
    if skipped_redacted > 0 {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Warning,
            code: BackupWarningCode::RedactedHeadersSkipped,
            message: format!(
                "{skipped_redacted} redacted sensitive header(s) were omitted instead of writing '[REDACTED]'."
            ),
            subject: None,
        });
    }

    let mut imported_domains = if sections.restore_managed_config {
        let mut doms = materialize_imported_domains(&bundle.payload.domains);
        if restore_mode == BackupRestoreMode::Replace {
            let imported_proj_ids: HashSet<_> = imported_projects.iter().map(|p| p.id).collect();
            let imported_route_ids: HashSet<_> = imported_routes.iter().map(|r| r.id).collect();
            for d in &mut doms {
                if d.assigned_project_id
                    .is_some_and(|pid| !imported_proj_ids.contains(&pid))
                {
                    d.assigned_project_id = None;
                }
                if d.assigned_route_id
                    .is_some_and(|rid| !imported_route_ids.contains(&rid))
                {
                    d.assigned_route_id = None;
                }
            }
        }
        doms
    } else {
        Vec::new()
    };

    // Ensure every imported route has a consistent DomainRegistryEntry when merged/replaced cleanly.
    if sections.restore_managed_config {
        let existing_dom_names: BTreeSet<String> = imported_domains
            .iter()
            .map(|d| d.domain.as_str().to_string())
            .collect();
        for r in &imported_routes {
            if !existing_dom_names.contains(r.domain.as_str()) {
                imported_domains.push(locops_core::domain::DomainRegistryEntry::new(
                    r.domain.clone(),
                    None,
                    Some(r.id),
                    Some(r.project_id),
                    None,
                    current_epoch_s(),
                ));
            }
        }
    }

    let candidate_saved_configs: Vec<GatewaySavedConfigEntry> = if sections.restore_saved_configs {
        bundle
            .payload
            .saved_configs
            .iter()
            .map(|cfg| {
                let (routes, _) =
                    materialize_imported_routes(&cfg.routes, &[], BackupRestoreMode::Merge, None);
                GatewaySavedConfigEntry {
                    id: cfg.id.clone(),
                    name: cfg.name.clone(),
                    description: cfg.description.clone(),
                    source_format: cfg.source_format.to_ascii_lowercase(),
                    raw_content: cfg.raw_content.clone(),
                    routes,
                    preserved_directives: cfg.preserved_directives.clone(),
                    config_hash: cfg.config_hash.clone(),
                    created_at_epoch_s: cfg.created_at_epoch_s,
                    updated_at_epoch_s: cfg.updated_at_epoch_s,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    // Capture full pre-restore state & WAL-safe SQLite backup BEFORE mutating anything!
    let imported_cert_ids: Vec<String> = candidate_certs.iter().map(|c| c.id.clone()).collect();
    let prev = capture_pre_restore_state(storage, paths, secret_store, &imported_cert_ids)?;
    let pre_restore_db_backup_path = storage
        .create_named_backup(&paths.backups_dir(), "pre-restore")
        .map_err(|e| AppError::database(format!("Pre-restore database backup failed: {e}")))?
        .map(|p| p.to_string_lossy().to_string());
    let _ = prune_automatic_backups(
        &paths.backups_dir(),
        prev.settings.backup_retention_count as usize,
    );

    // Capture pre-restore config history snapshot in SQLite
    let pre_restore_snapshot_id = {
        let runtime_tls_dir = paths.runtime_tls_dir();
        let active: Vec<Route> = prev
            .routes
            .iter()
            .filter(|r| r.status == RouteStatus::Active)
            .cloned()
            .collect();
        let custom_certs =
            collect_custom_cert_map(storage, &active, secret_store, &runtime_tls_dir, false)?;
        let caddyfile = gateway_applier.render_caddyfile(&active, &custom_certs);
        let config_hash = locops_gateway::caddy::config::compute_routes_state_hash(&prev.routes);
        let (state_snap, _) =
            locops_core::domain::config_history::ManagedStateSnapshot::from_live_state(
                &prev.projects,
                &prev.routes,
                &prev.domains,
                &caddyfile,
            );
        let entry = storage
            .gateway_snapshot_repository()
            .save_snapshot_with_state(
                &config_hash,
                &prev.routes,
                &caddyfile,
                Some(&state_snap),
                "pre_restore",
                None,
                Some("Automatic checkpoint before backup restore"),
                false,
            )?;
        Some(entry.id)
    };

    // Execute multi-layer mutation with full atomic rollback on any failure.
    let mut caddy_applied = false;
    let mutate_result: Result<(locops_storage::BackupRestoreTxCounts, usize, bool), AppError> =
        (|| {
            let mut secrets_written = 0usize;

            if sections.restore_certificates {
                for (cert_path, pem) in &cert_pems_to_write {
                    write_atomic_certificate_pem(cert_path, pem)?;
                }
                for (cert_id, (_, key_pem)) in &tls_key_by_cert_id {
                    let sr = SecretRef::new("tls", cert_id)
                        .with_description("Restored custom TLS private key");
                    secret_store.set_secret(&sr, &SecretValue::from_str(key_pem.as_str()))?;
                    secrets_written += 1;
                }
            }

            let counts = storage.apply_backup_restore_tx(&BackupRestoreTxSpec {
                mode: restore_mode,
                restore_managed_config: sections.restore_managed_config,
                projects: &imported_projects,
                routes: &imported_routes,
                domains: &imported_domains,
                restore_saved_configs: sections.restore_saved_configs,
                saved_configs: &candidate_saved_configs,
                restore_certificates: sections.restore_certificates,
                certificates: &candidate_certs,
            })?;

            let mut settings_restored = false;
            if let Some(new_settings) = candidate_settings_opt {
                handle_settings_update(paths, new_settings)?;
                settings_restored = true;
            }

            if sections.restore_managed_config
                && sections.apply_to_gateway
                && gateway_applier.is_gateway_reachable()
            {
                let eff_routes = storage.route_repository().list_all_routes()?;
                let active_routes: Vec<Route> = eff_routes
                    .iter()
                    .filter(|r| r.status == RouteStatus::Active)
                    .cloned()
                    .collect();

                let validation = gateway_applier.validate_candidate_routes(&active_routes)?;
                if !validation.is_valid {
                    return Err(AppError::validation(format!(
                        "Restored configuration failed Caddy dry-run validation: {}",
                        validation.diagnostics.join("; ")
                    )));
                }

                let runtime_tls_dir = paths.runtime_tls_dir();
                let custom_certs = collect_custom_cert_map(
                    storage,
                    &active_routes,
                    secret_store,
                    &runtime_tls_dir,
                    false,
                )?;
                let custom_cert_pems =
                    crate::routes::collect_custom_cert_pems(storage, &active_routes, secret_store)?;
                let apply_outcome = gateway_applier.apply_candidate_routes_with_pems(
                    &active_routes,
                    &custom_certs,
                    &custom_cert_pems,
                )?;
                if !apply_outcome.applied {
                    return Err(AppError::gateway(format!(
                        "Gateway rejected restored configuration: {}",
                        apply_outcome.message
                    )));
                }
                caddy_applied = true;
            }

            Ok((counts, secrets_written, settings_restored))
        })();

    match mutate_result {
        Ok((counts, secrets_written, settings_restored)) => {
            let mut fw_sync_outcome: Option<crate::firewall::RouteFirewallSyncOutcome> = None;
            let mut firewall_restored_ports: Vec<u16> = Vec::new();
            let mut firewall_warning: Option<String> = None;

            if sections.restore_managed_config {
                let eff_projects = storage.project_repository().list_projects()?;
                let eff_routes = storage.route_repository().list_all_routes()?;
                let eff_domains = storage.domain_repository().list_all()?;

                if sections.restore_firewall_rules
                    && !bundle.payload.route_firewall_rules.is_empty()
                {
                    if let Some(fw) = firewall_service {
                        let valid_route_ids: HashSet<String> =
                            eff_routes.iter().map(|r| r.id.to_string()).collect();
                        let rules_for_routes: Vec<RouteFirewallRuleSnapshot> = bundle
                            .payload
                            .route_firewall_rules
                            .iter()
                            .filter(|fw_rule| valid_route_ids.contains(&fw_rule.route_id))
                            .cloned()
                            .collect();
                        if !rules_for_routes.is_empty() {
                            let fw_res = crate::firewall::restore_missing_route_firewall_rules(
                                fw,
                                &rules_for_routes,
                            );
                            firewall_restored_ports = fw_res.synced_ports.clone();
                            firewall_warning = fw_res.warning.clone();
                            fw_sync_outcome = Some(fw_res);
                        }
                    }
                }

                let eff_active: Vec<Route> = eff_routes
                    .iter()
                    .filter(|r| r.status == RouteStatus::Active)
                    .cloned()
                    .collect();
                let runtime_tls_dir = paths.runtime_tls_dir();
                let custom_certs = collect_custom_cert_map(
                    storage,
                    &eff_active,
                    secret_store,
                    &runtime_tls_dir,
                    false,
                )?;
                let caddyfile = gateway_applier.render_caddyfile(&eff_active, &custom_certs);
                let config_hash =
                    locops_gateway::caddy::config::compute_routes_state_hash(&eff_routes);
                let fw_rules_for_snap = firewall_service
                    .map(|fw| {
                        crate::firewall::collect_all_route_firewall_snapshots_for_storage(
                            fw, storage,
                        )
                    })
                    .unwrap_or_default();
                let (base_snap, _) =
                    locops_core::domain::config_history::ManagedStateSnapshot::from_live_state(
                        &eff_projects,
                        &eff_routes,
                        &eff_domains,
                        &caddyfile,
                    );
                let state_snap = base_snap.with_firewall_rules(fw_rules_for_snap);
                let _ = storage
                    .gateway_snapshot_repository()
                    .save_snapshot_with_state(
                        &config_hash,
                        &eff_routes,
                        &state_snap.caddyfile,
                        Some(&state_snap),
                        "backup_restore",
                        None,
                        Some("Restored from LocOps backup bundle"),
                        true,
                    );
            }

            Ok((
                BackupRestoreOutcome {
                    restored: true,
                    pre_restore_db_backup_path,
                    pre_restore_snapshot_id,
                    settings_restored,
                    projects_restored: counts.projects_written,
                    routes_restored: counts.routes_written,
                    domains_restored: counts.domains_written,
                    saved_configs_restored: counts.saved_configs_written,
                    certificates_restored: counts.certificates_written,
                    secrets_restored: secrets_written,
                    caddy_applied,
                    rollback_performed: false,
                    firewall_restored_ports,
                    firewall_warning,
                    warnings,
                    message: "Backup restored successfully".to_string(),
                },
                fw_sync_outcome,
            ))
        }
        Err(err) => {
            let rollback_res = rollback_pre_restore_state(storage, paths, secret_store, &prev);
            let gw_rb_res = if caddy_applied {
                gateway_applier.rollback_gateway()
            } else {
                Ok(())
            };
            match (rollback_res, gw_rb_res) {
                (Ok(()), Ok(())) => Err(AppError::new(
                    err.code,
                    err.category,
                    format!(
                        "{}; automatic rollback to pre-restore state succeeded",
                        err.message
                    ),
                )),
                (rb_r, gw_r) => {
                    let mut details = Vec::new();
                    if let Err(e) = rb_r {
                        details.push(format!("local state: {}", e.message));
                    }
                    if let Err(e) = gw_r {
                        details.push(format!("gateway: {}", e.message));
                    }
                    Err(AppError::internal(format!(
                        "Restore failed ({}) AND rollback encountered errors ({})",
                        err.message,
                        details.join("; ")
                    )))
                }
            }
        }
    }
}
