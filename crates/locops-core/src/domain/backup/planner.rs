use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use super::types::*;
use super::validation::{is_cross_platform_path_incompatible, redact_route_for_backup};
use crate::domain::config_history::{
    compute_config_diff, ConfigDiffMeta, DomainSnapshotItem, ManagedStateSnapshot,
    ProjectSnapshotItem, RouteSnapshotItem, MANAGED_STATE_SCHEMA_VERSION,
};
use crate::domain::dns::DomainRegistryEntry;
use crate::domain::models::{
    normalize_project_icon, normalize_project_icon_color, DomainName, HeaderDirection, HeaderRule,
    Project, ProjectId, Route, RouteId, UpstreamTarget,
};

/// Converts decrypted sensitive header records keyed by `(route_id, header_name_lowercase, direction)`.
pub type DecryptedHeaderSecretMap = HashMap<(String, String, HeaderDirection), String>;

/// Converts `BackupProjectItem` slice into domain `Project` values, annotating missing local root paths.
#[must_use]
pub fn materialize_imported_projects(items: &[BackupProjectItem]) -> Vec<Project> {
    items
        .iter()
        .filter_map(|p| {
            let id = ProjectId::parse(&p.id).ok()?;
            let icon = normalize_project_icon(Some(&p.icon)).ok()?;
            let icon_color = normalize_project_icon_color(Some(&p.icon_color)).ok()?;
            Some(Project {
                id,
                name: p.name.trim().to_string(),
                root_path: p.root_path.clone(),
                icon,
                icon_color,
                sort_order: p.sort_order,
                created_at_epoch_s: p.created_at_epoch_s,
            })
        })
        .collect()
}

/// Converts `BackupRouteItem` slice into domain `Route` values while preventing literal `[REDACTED]`
/// injection and optionally preserving or restoring decrypted secret header values.
///
/// Returns `(routes, redacted_headers_skipped_count)`.
#[must_use]
pub fn materialize_imported_routes(
    items: &[BackupRouteItem],
    existing_routes: &[Route],
    mode: BackupRestoreMode,
    decrypted_headers: Option<&DecryptedHeaderSecretMap>,
) -> (Vec<Route>, usize) {
    let existing_by_domain: HashMap<String, &Route> = existing_routes
        .iter()
        .map(|r| (r.domain.as_str().to_string(), r))
        .collect();
    let existing_by_id: HashMap<String, &Route> = existing_routes
        .iter()
        .map(|r| (r.id.to_string(), r))
        .collect();

    let mut out = Vec::with_capacity(items.len());
    let mut skipped_redacted = 0usize;

    for item in items {
        let Ok(id) = RouteId::parse(&item.id) else {
            continue;
        };
        let Ok(project_id) = ProjectId::parse(&item.project_id) else {
            continue;
        };
        let Ok(domain) = DomainName::parse(&item.domain) else {
            continue;
        };
        let Ok(target) = UpstreamTarget::new(&item.target_host, item.target_port) else {
            continue;
        };

        let existing_match = existing_by_id
            .get(&item.id)
            .or_else(|| existing_by_domain.get(domain.as_str()))
            .copied();

        let mut resolved_headers = Vec::new();
        for h in &item.custom_headers {
            let is_masked = h.redacted || h.value == REDACTED_HEADER_PLACEHOLDER;
            if !is_masked {
                resolved_headers.push(HeaderRule::new(
                    h.name.clone(),
                    h.value.clone(),
                    h.direction,
                ));
                continue;
            }

            // Priority 1: decrypted secret value from the encrypted secrets envelope.
            if let Some(secret_map) = decrypted_headers {
                if let Some(secret_val) =
                    secret_map.get(&(item.id.clone(), h.name.to_ascii_lowercase(), h.direction))
                {
                    resolved_headers.push(HeaderRule::new(
                        h.name.clone(),
                        secret_val.clone(),
                        h.direction,
                    ));
                    continue;
                }
            }

            // Priority 2: in Merge mode, keep any existing non-redacted header on the local route.
            if mode == BackupRestoreMode::Merge {
                if let Some(existing) = existing_match {
                    if let Some(prev) = existing.custom_headers.iter().find(|eh| {
                        eh.direction == h.direction
                            && eh.name.eq_ignore_ascii_case(&h.name)
                            && eh.value != REDACTED_HEADER_PLACEHOLDER
                    }) {
                        resolved_headers.push(prev.clone());
                        continue;
                    }
                }
            }

            // Never import the literal `[REDACTED]` placeholder.
            skipped_redacted += 1;
        }

        out.push(Route {
            id,
            project_id,
            domain,
            target,
            tls_mode: item.tls_mode,
            status: item.status,
            created_at_epoch_s: item.created_at_epoch_s,
            websocket_support: item.websocket_support,
            custom_headers: resolved_headers,
        });
    }

    (out, skipped_redacted)
}

/// Converts `BackupDomainItem` slice into domain `DomainRegistryEntry` values.
#[must_use]
pub fn materialize_imported_domains(items: &[BackupDomainItem]) -> Vec<DomainRegistryEntry> {
    items
        .iter()
        .filter_map(|d| {
            let domain = DomainName::parse(&d.domain).ok()?;
            let expected_ip = d
                .expected_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse::<IpAddr>().ok());
            let assigned_route_id = d
                .assigned_route_id
                .as_deref()
                .and_then(|s| RouteId::parse(s).ok());
            let assigned_project_id = d
                .assigned_project_id
                .as_deref()
                .and_then(|s| ProjectId::parse(s).ok());

            Some(DomainRegistryEntry {
                domain,
                kind: d.kind,
                expected_ip,
                assigned_route_id,
                assigned_project_id,
                notes: d.notes.clone(),
                created_at_epoch_s: d.created_at_epoch_s,
                last_diagnostic: None,
            })
        })
        .collect()
}

/// Computes merged candidate state (`projects`, `routes`, `domains`) for preview or transactional restore.
#[must_use]
pub fn compute_effective_managed_state(
    existing_projects: &[Project],
    existing_routes: &[Route],
    existing_domains: &[DomainRegistryEntry],
    imported_projects: &[Project],
    imported_routes: &[Route],
    imported_domains: &[DomainRegistryEntry],
    mode: BackupRestoreMode,
) -> (Vec<Project>, Vec<Route>, Vec<DomainRegistryEntry>) {
    match mode {
        BackupRestoreMode::Replace => (
            imported_projects.to_vec(),
            imported_routes.to_vec(),
            imported_domains.to_vec(),
        ),
        BackupRestoreMode::Merge => {
            let mut proj_map: BTreeMap<String, Project> = existing_projects
                .iter()
                .map(|p| (p.id.to_string(), p.clone()))
                .collect();
            for p in imported_projects {
                proj_map.insert(p.id.to_string(), p.clone());
            }

            let mut route_by_domain: BTreeMap<String, Route> = existing_routes
                .iter()
                .map(|r| (r.domain.as_str().to_string(), r.clone()))
                .collect();
            for r in imported_routes {
                // If an existing route shares ID under a different domain, replace cleanly by ID as well.
                route_by_domain.retain(|_, existing| existing.id != r.id);
                route_by_domain.insert(r.domain.as_str().to_string(), r.clone());
            }

            let mut dom_map: BTreeMap<String, DomainRegistryEntry> = existing_domains
                .iter()
                .map(|d| (d.domain.as_str().to_string(), d.clone()))
                .collect();
            for d in imported_domains {
                dom_map.insert(d.domain.as_str().to_string(), d.clone());
            }

            (
                proj_map.into_values().collect(),
                route_by_domain.into_values().collect(),
                dom_map.into_values().collect(),
            )
        }
    }
}

/// Computes sanitized `BackupSettingsSnapshot` after cross-platform normalization and field diffing.
#[must_use]
pub fn compute_settings_diff(
    current: &BackupSettingsSnapshot,
    imported: &BackupSettingsSnapshot,
    source_platform: &str,
    current_platform: &str,
) -> (BackupSettingsSnapshot, Vec<BackupSettingsDiffItem>, bool) {
    let mut normalized = imported.clone();
    normalized.schema_version = 2;
    if normalized.backup_retention_count.is_none() {
        normalized.backup_retention_count = Some(DEFAULT_BACKUP_RETENTION_COUNT);
    }
    if normalized.check_updates_on_startup.is_none() {
        normalized.check_updates_on_startup = Some(false);
    }
    let mut caddy_path_cleared = false;

    if let Some(ref binary_path) = imported.caddy_binary_path {
        if is_cross_platform_path_incompatible(source_platform, current_platform, binary_path) {
            normalized.caddy_binary_path = None;
            caddy_path_cleared = true;
        }
    }

    let mut diffs = Vec::new();
    let mut push_diff = |field: &str, before: String, after: String| {
        if before != after {
            diffs.push(BackupSettingsDiffItem {
                field: field.to_string(),
                before,
                after,
            });
        }
    };

    push_diff("locale", current.locale.clone(), normalized.locale.clone());
    push_diff(
        "theme_id",
        current.theme_id.clone(),
        normalized.theme_id.clone(),
    );
    push_diff(
        "density",
        current.density.clone(),
        normalized.density.clone(),
    );
    push_diff(
        "minimize_to_tray",
        current.minimize_to_tray.to_string(),
        normalized.minimize_to_tray.to_string(),
    );
    push_diff(
        "caddy_binary_path",
        current.caddy_binary_path.clone().unwrap_or_default(),
        normalized.caddy_binary_path.clone().unwrap_or_default(),
    );
    push_diff(
        "backup_retention_count",
        current
            .backup_retention_count
            .unwrap_or(DEFAULT_BACKUP_RETENTION_COUNT)
            .to_string(),
        normalized
            .backup_retention_count
            .unwrap_or(DEFAULT_BACKUP_RETENTION_COUNT)
            .to_string(),
    );
    push_diff(
        "check_updates_on_startup",
        current
            .check_updates_on_startup
            .unwrap_or(false)
            .to_string(),
        normalized
            .check_updates_on_startup
            .unwrap_or(false)
            .to_string(),
    );
    push_diff(
        "notifications.enabled",
        current.notifications.enabled.to_string(),
        normalized.notifications.enabled.to_string(),
    );
    push_diff(
        "notifications.desktop_alerts",
        current.notifications.desktop_alerts.to_string(),
        normalized.notifications.desktop_alerts.to_string(),
    );
    push_diff(
        "notifications.gateway_events",
        current.notifications.gateway_events.to_string(),
        normalized.notifications.gateway_events.to_string(),
    );
    push_diff(
        "notifications.project_events",
        current.notifications.project_events.to_string(),
        normalized.notifications.project_events.to_string(),
    );
    push_diff(
        "notifications.certificate_expiry",
        current.notifications.certificate_expiry.to_string(),
        normalized.notifications.certificate_expiry.to_string(),
    );

    (normalized, diffs, caddy_path_cleared)
}

/// Converts a `ManagedStateSnapshot` with an arbitrary Caddyfile string for backup preview diffing.
#[must_use]
pub fn build_backup_snapshot_from_parts(
    projects: &[Project],
    routes: &[Route],
    domains: &[DomainRegistryEntry],
    caddyfile: &str,
) -> (ManagedStateSnapshot, usize) {
    let (mut snap, redacted_count) =
        ManagedStateSnapshot::from_live_state(projects, routes, domains, caddyfile);
    snap.schema_version = MANAGED_STATE_SCHEMA_VERSION;
    snap.projects = projects
        .iter()
        .map(|p| ProjectSnapshotItem {
            id: p.id.to_string(),
            name: p.name.clone(),
            root_path: p.root_path.clone(),
            icon: p.icon.clone(),
            icon_color: p.icon_color.clone(),
            sort_order: p.sort_order,
        })
        .collect();
    snap.routes = routes
        .iter()
        .map(|r| {
            let (item, _) = redact_route_for_backup(r);
            RouteSnapshotItem {
                id: item.id,
                project_id: item.project_id,
                domain: item.domain,
                target_host: item.target_host,
                target_port: item.target_port,
                tls_mode: item.tls_mode,
                status: item.status,
                websocket_support: item.websocket_support,
                custom_headers: item
                    .custom_headers
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect(),
            }
        })
        .collect();
    snap.domains = domains
        .iter()
        .map(|d| DomainSnapshotItem {
            domain: d.domain.as_str().to_string(),
            kind: d.kind,
            expected_ip: d.expected_ip.map(|ip| ip.to_string()),
            assigned_route_id: d.assigned_route_id.map(|id| id.to_string()),
            assigned_project_id: d.assigned_project_id.map(|id| id.to_string()),
        })
        .collect();
    snap.projects.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    snap.routes
        .sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.id.cmp(&b.id)));
    snap.domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    (snap, redacted_count)
}

/// Helper context for assembling a full `BackupImportPreview`.
pub struct BackupPreviewInput<'a> {
    pub bundle: &'a LocOpsBackupBundle,
    pub integrity_valid: bool,
    pub current_platform: &'a str,
    pub restore_mode: BackupRestoreMode,
    pub sections: BackupRestoreSections,
    pub current_settings: &'a BackupSettingsSnapshot,
    pub current_projects: &'a [Project],
    pub current_routes: &'a [Route],
    pub current_domains: &'a [DomainRegistryEntry],
    pub current_caddyfile: &'a str,
    pub candidate_caddyfile_fn: &'a dyn Fn(&[Route]) -> String,
    pub existing_saved_config_ids: &'a BTreeSet<String>,
    pub existing_custom_cert_fingerprints: &'a BTreeSet<String>,
    pub existing_firewall_rule_ids: &'a BTreeSet<String>,
    pub missing_project_root_paths: &'a [String],
    pub decrypted_headers: Option<&'a DecryptedHeaderSecretMap>,
    pub unlocked_tls_keys_count: usize,
    pub unlocked_sensitive_headers_count: usize,
    pub passphrase_error: Option<String>,
}

/// Builds a deterministic read-only `BackupImportPreview` with diffs, conflicts, and compatibility warnings.
#[must_use]
pub fn build_backup_import_preview(input: BackupPreviewInput<'_>) -> BackupImportPreview {
    let bundle = input.bundle;
    let secrets_unlocked = bundle.includes_encrypted_secrets && input.decrypted_headers.is_some();
    let secrets_locked = bundle.includes_encrypted_secrets && !secrets_unlocked;

    let mut warnings = Vec::new();
    let mut conflicts = Vec::new();
    let mut blocking = false;

    if !input.integrity_valid {
        blocking = true;
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Blocking,
            code: BackupWarningCode::IntegrityMismatch,
            message: "Backup payload SHA-256 checksum does not match file contents.".to_string(),
            subject: None,
        });
    }

    if !bundle
        .source_platform
        .eq_ignore_ascii_case(input.current_platform)
    {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Info,
            code: BackupWarningCode::CrossPlatformMigration,
            message: format!(
                "Backup created on '{}' is being imported on '{}'. Machine-specific paths will be checked.",
                bundle.source_platform, input.current_platform
            ),
            subject: Some(bundle.source_platform.clone()),
        });
    }

    if let Some(ref err_msg) = input.passphrase_error {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Warning,
            code: BackupWarningCode::InvalidPassphrase,
            message: err_msg.clone(),
            subject: None,
        });
    } else if secrets_locked {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Warning,
            code: BackupWarningCode::EncryptedSecretsLocked,
            message: "This backup contains encrypted secrets. Enter the passphrase to restore TLS private keys and sensitive headers, or proceed without secrets.".to_string(),
            subject: None,
        });
    }

    if input.restore_mode == BackupRestoreMode::Replace {
        warnings.push(BackupCompatibilityWarning {
            severity: BackupWarningSeverity::Warning,
            code: BackupWarningCode::ReplaceModeDestructive,
            message: "Replace mode will remove existing local items in each selected section before restoring backup entries.".to_string(),
            subject: None,
        });
    }

    // Settings diff & cross-platform Caddy binary check
    let settings_diff = if input.sections.restore_settings {
        if let Some(ref imported_settings) = bundle.payload.settings {
            let (_, diffs, caddy_path_cleared) = compute_settings_diff(
                input.current_settings,
                imported_settings,
                &bundle.source_platform,
                input.current_platform,
            );
            if caddy_path_cleared {
                warnings.push(BackupCompatibilityWarning {
                    severity: BackupWarningSeverity::Warning,
                    code: BackupWarningCode::CaddyBinaryPathCleared,
                    message: "Cleared source caddy_binary_path because it belongs to another operating system.".to_string(),
                    subject: imported_settings.caddy_binary_path.clone(),
                });
            }
            diffs
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Managed config diff + conflicts + redacted header warnings
    let config_diff = if input.sections.restore_managed_config
        && (!bundle.payload.projects.is_empty()
            || !bundle.payload.routes.is_empty()
            || !bundle.payload.domains.is_empty())
    {
        let imported_projects = materialize_imported_projects(&bundle.payload.projects);
        let (imported_routes, skipped_redacted) = materialize_imported_routes(
            &bundle.payload.routes,
            input.current_routes,
            input.restore_mode,
            if input.sections.restore_secrets {
                input.decrypted_headers
            } else {
                None
            },
        );
        let imported_domains = materialize_imported_domains(&bundle.payload.domains);

        if skipped_redacted > 0 {
            warnings.push(BackupCompatibilityWarning {
                severity: BackupWarningSeverity::Warning,
                code: BackupWarningCode::RedactedHeadersSkipped,
                message: format!(
                    "{skipped_redacted} redacted sensitive route header(s) have no unlocked secret value and will be omitted rather than importing '[REDACTED]'."
                ),
                subject: None,
            });
        }

        if input.restore_mode == BackupRestoreMode::Merge {
            let existing_proj_ids: BTreeSet<String> = input
                .current_projects
                .iter()
                .map(|p| p.id.to_string())
                .collect();
            for p in &imported_projects {
                if existing_proj_ids.contains(&p.id.to_string()) {
                    conflicts.push(BackupConflictItem {
                        entity_kind: "project".to_string(),
                        identifier: p.name.clone(),
                        resolution: "update_existing".to_string(),
                        details: format!("Project ID {} already exists and will be updated.", p.id),
                        target: Some(p.id.to_string()),
                    });
                }
            }

            let existing_route_domains: BTreeSet<&str> = input
                .current_routes
                .iter()
                .map(|r| r.domain.as_str())
                .collect();
            for r in &imported_routes {
                if existing_route_domains.contains(r.domain.as_str()) {
                    let target_addr = r.target.address();
                    conflicts.push(BackupConflictItem {
                        entity_kind: "route".to_string(),
                        identifier: r.domain.as_str().to_string(),
                        resolution: "overwrite_matching_domain".to_string(),
                        details: format!(
                            "Route for domain '{}' exists locally and will be updated to point to {}.",
                            r.domain.as_str(),
                            target_addr
                        ),
                        target: Some(target_addr),
                    });
                }
            }
        }

        for missing_path in input.missing_project_root_paths {
            warnings.push(BackupCompatibilityWarning {
                severity: BackupWarningSeverity::Info,
                code: BackupWarningCode::MissingProjectRootPath,
                message: format!(
                    "Project root directory '{missing_path}' does not exist on this machine."
                ),
                subject: Some(missing_path.clone()),
            });
        }

        let (eff_projects, eff_routes, eff_domains) = compute_effective_managed_state(
            input.current_projects,
            input.current_routes,
            input.current_domains,
            &imported_projects,
            &imported_routes,
            &imported_domains,
            input.restore_mode,
        );

        let (base_snap, base_redacted) = build_backup_snapshot_from_parts(
            input.current_projects,
            input.current_routes,
            input.current_domains,
            input.current_caddyfile,
        );
        let candidate_caddyfile = (input.candidate_caddyfile_fn)(&eff_routes);
        let (target_snap, target_redacted) = build_backup_snapshot_from_parts(
            &eff_projects,
            &eff_routes,
            &eff_domains,
            &candidate_caddyfile,
        );

        let report = compute_config_diff(
            &base_snap,
            &target_snap,
            ConfigDiffMeta {
                base_label: "current_local_state".to_string(),
                target_label: "after_backup_import".to_string(),
                base_hash: format!("local-{}", input.current_routes.len()),
                target_hash: bundle.payload_sha256.chars().take(16).collect(),
                base_timestamp_epoch_s: None,
                target_timestamp_epoch_s: Some(bundle.created_at_epoch_s),
            },
            base_redacted.max(target_redacted),
        );
        Some(report)
    } else {
        None
    };

    // Saved Gateway configs counts
    let (saved_configs_added, saved_configs_updated, saved_configs_removed) =
        if input.sections.restore_saved_configs {
            let mut added = 0usize;
            let mut updated = 0usize;
            for cfg in &bundle.payload.saved_configs {
                if input.existing_saved_config_ids.contains(&cfg.id) {
                    updated += 1;
                } else {
                    added += 1;
                }
            }
            let removed = if input.restore_mode == BackupRestoreMode::Replace {
                let imported_ids: BTreeSet<&str> = bundle
                    .payload
                    .saved_configs
                    .iter()
                    .map(|c| c.id.as_str())
                    .collect();
                input
                    .existing_saved_config_ids
                    .iter()
                    .filter(|id| !imported_ids.contains(id.as_str()))
                    .count()
            } else {
                0
            };
            (added, updated, removed)
        } else {
            (0, 0, 0)
        };

    // Certificates preview & missing private key check
    let certificates_to_import = if input.sections.restore_certificates {
        let mut count = 0usize;
        for cert in &bundle.payload.certificates {
            count += 1;
            if input
                .existing_custom_cert_fingerprints
                .contains(&cert.fingerprint_sha256)
            {
                conflicts.push(BackupConflictItem {
                    entity_kind: "certificate".to_string(),
                    identifier: cert.subject_cn.clone(),
                    resolution: "update_existing".to_string(),
                    details: format!(
                        "Certificate '{}' ({}) already exists locally.",
                        cert.subject_cn, cert.fingerprint_sha256
                    ),
                    target: Some(cert.fingerprint_sha256.clone()),
                });
            }
            let will_have_key = cert.has_encrypted_private_key
                && input.sections.restore_secrets
                && secrets_unlocked;
            if !will_have_key {
                warnings.push(BackupCompatibilityWarning {
                    severity: BackupWarningSeverity::Warning,
                    code: BackupWarningCode::CertificateMissingPrivateKey,
                    message: format!(
                        "Custom certificate '{}' will be imported without a private key; CustomCert routes referencing it require key unlock or manual re-import.",
                        cert.subject_cn
                    ),
                    subject: Some(cert.subject_cn.clone()),
                });
            }
        }
        count
    } else {
        0
    };

    let has_managed_config = !bundle.payload.projects.is_empty()
        || !bundle.payload.routes.is_empty()
        || !bundle.payload.domains.is_empty()
        || !bundle.payload.route_firewall_rules.is_empty();

    let (firewall_rules_count, missing_firewall_rules_count) = if has_managed_config {
        let total = bundle.payload.route_firewall_rules.len();
        let missing = bundle
            .payload
            .route_firewall_rules
            .iter()
            .filter(|fw| !input.existing_firewall_rule_ids.contains(&fw.rule_id))
            .count();
        (total, missing)
    } else {
        (0, 0)
    };

    BackupImportPreview {
        schema_version: bundle.schema_version,
        app_version: bundle.app_version.clone(),
        created_at_epoch_s: bundle.created_at_epoch_s,
        source_platform: bundle.source_platform.clone(),
        current_platform: input.current_platform.to_string(),
        integrity_valid: input.integrity_valid,
        includes_encrypted_secrets: bundle.includes_encrypted_secrets,
        secrets_locked,
        secrets_unlocked,
        unlocked_tls_keys_count: input.unlocked_tls_keys_count,
        unlocked_sensitive_headers_count: input.unlocked_sensitive_headers_count,
        has_settings: bundle.payload.settings.is_some(),
        has_managed_config,
        has_saved_configs: !bundle.payload.saved_configs.is_empty(),
        has_certificates: !bundle.payload.certificates.is_empty(),
        restore_mode: input.restore_mode,
        sections: input.sections,
        config_diff,
        settings_diff,
        saved_configs_added,
        saved_configs_updated,
        saved_configs_removed,
        certificates_to_import,
        firewall_rules_count,
        missing_firewall_rules_count,
        conflicts,
        warnings,
        can_apply: !blocking,
    }
}
