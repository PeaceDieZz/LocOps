//! Desktop Backup, Export, Import Preview, and Atomic Restore orchestration (LOC-0071).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use locops_core::application::firewall_service::FirewallService;
use locops_core::domain::backup::{
    build_backup_import_preview, compute_settings_diff, is_safe_cert_id,
    materialize_imported_domains, materialize_imported_projects, materialize_imported_routes,
    redact_route_for_backup, sanitize_saved_config_content_for_backup,
    validate_backup_bundle_schema, BackupCertificateItem, BackupCompatibilityWarning,
    BackupDomainItem, BackupExportSections, BackupImportPreview, BackupNotificationSettings,
    BackupPayload, BackupPreviewInput, BackupProjectItem, BackupRestoreMode, BackupRestoreOutcome,
    BackupRestoreSections, BackupSavedConfigItem, BackupSettingsSnapshot, BackupWarningCode,
    BackupWarningSeverity, DecryptedHeaderSecretMap, LocOpsBackupBundle, BACKUP_SCHEMA_VERSION,
    DEFAULT_BACKUP_RETENTION_COUNT, MAX_BACKUP_FILE_BYTES,
};
use locops_core::domain::config_history::RouteFirewallRuleSnapshot;
use locops_core::domain::{
    AppError, CertificateMetadata, CertificateSource, Route, RouteStatus, SecretRef, SecretValue,
    SECRET_URI_SCHEME,
};
use locops_core::ports::{
    ApplyOutcome, CertificateRepositoryPort, DomainRepositoryPort, FirewallDiscoveryPort,
    FirewallManagerPort, GatewayProviderPort, ProjectRepositoryPort, RouteRepositoryPort,
    SecretStorePort, ValidationOutcome,
};
use locops_gateway::caddy::config::compute_raw_payload_hash;
use locops_gateway::CaddyGatewayProvider;
use locops_platform::{parse_pem_certificate, validate_key_pem};
use locops_secrets::{
    compute_canonical_payload_sha256, decrypt_backup_secrets, encrypt_backup_secrets,
    generate_backup_session_id, validate_backup_passphrase, BackupRouteHeaderSecret,
    BackupSecretsPayload, BackupTlsKeySecret,
};
use locops_storage::{
    prune_automatic_backups, BackupRestoreTxSpec, GatewaySavedConfigEntry, SqliteStorage,
};

use crate::paths::AppPaths;
use crate::routes::collect_custom_cert_map;
use crate::settings::{
    handle_settings_get, handle_settings_update, validate_settings, AppSettings,
    NotificationSettings,
};

const MAX_ACTIVE_IMPORT_SESSIONS: usize = 5;

/// In-memory session registry mapping opaque `session_id` tokens to user-picked `.locops-backup.json` paths.
///
/// The frontend never supplies arbitrary filesystem paths to repreview or apply IPC commands.
#[derive(Debug, Default)]
pub struct ManagedBackupSessions {
    sessions: Mutex<VecDeque<(String, PathBuf)>>,
}

impl ManagedBackupSessions {
    /// Creates an empty session registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated file path under a newly generated random session ID.
    pub fn register_path(&self, path: PathBuf) -> Result<String, AppError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|e| AppError::internal(format!("Backup session lock poisoned: {e}")))?;

        let id = generate_backup_session_id();
        while guard.len() >= MAX_ACTIVE_IMPORT_SESSIONS {
            guard.pop_front();
        }
        guard.push_back((id.clone(), path));
        Ok(id)
    }

    /// Looks up the server-owned `PathBuf` associated with `session_id`.
    pub fn resolve_path(&self, session_id: &str) -> Result<PathBuf, AppError> {
        let clean = session_id.trim();
        if clean.is_empty() {
            return Err(AppError::validation(
                "Backup import session ID cannot be empty",
            ));
        }
        let guard = self
            .sessions
            .lock()
            .map_err(|e| AppError::internal(format!("Backup session lock poisoned: {e}")))?;
        guard
            .iter()
            .rev()
            .find(|(id, _)| id == clean)
            .map(|(_, path)| path.clone())
            .ok_or_else(|| {
                AppError::not_found(
                    "Backup import session expired or unknown; please select the backup file again",
                )
            })
    }

    /// Removes `session_id` after restore completion.
    pub fn remove(&self, session_id: &str) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|(id, _)| id != session_id.trim());
        }
    }
}

/// Request payload for `backup_export_bundle_file`.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupExportRequest {
    pub sections: BackupExportSections,
    pub include_encrypted_secrets: bool,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for BackupExportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupExportRequest")
            .field("sections", &self.sections)
            .field("include_encrypted_secrets", &self.include_encrypted_secrets)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for BackupExportRequest {
    fn drop(&mut self) {
        if let Some(ref mut pass) = self.passphrase {
            pass.zeroize();
        }
    }
}

/// Summary returned to UI after exporting a backup bundle file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExportOutcome {
    pub saved_path: String,
    pub byte_size: usize,
    pub includes_encrypted_secrets: bool,
    pub projects_count: usize,
    pub routes_count: usize,
    pub domains_count: usize,
    pub saved_configs_count: usize,
    pub certificates_count: usize,
    pub encrypted_tls_keys_count: usize,
    pub encrypted_headers_count: usize,
}

/// Result returned when the user selects a backup file for import preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupImportSessionStart {
    pub session_id: String,
    pub file_name: String,
    pub byte_size: usize,
    pub preview: BackupImportPreview,
}

/// Request payload for `backup_repreview_import` and `backup_apply_import`.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupImportActionRequest {
    pub session_id: String,
    pub restore_mode: BackupRestoreMode,
    pub sections: BackupRestoreSections,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for BackupImportActionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupImportActionRequest")
            .field("session_id", &self.session_id)
            .field("restore_mode", &self.restore_mode)
            .field("sections", &self.sections)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for BackupImportActionRequest {
    fn drop(&mut self) {
        if let Some(ref mut pass) = self.passphrase {
            pass.zeroize();
        }
    }
}

/// Gateway abstraction so production applies via `CaddyGatewayProvider` and unit tests can simulate
/// validation/apply failures to verify full multi-layer rollback deterministically.
pub trait BackupGatewayApplier {
    fn is_gateway_reachable(&self) -> bool;
    fn render_caddyfile(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String;
    fn validate_candidate_routes(
        &self,
        active_routes: &[Route],
    ) -> Result<ValidationOutcome, AppError>;
    fn apply_candidate_routes(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError>;
    fn apply_candidate_routes_with_pems(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
        _custom_cert_pems: &HashMap<String, locops_gateway::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_routes(active_routes, custom_certs)
    }
    fn rollback_gateway(&self) -> Result<(), AppError>;
}

impl BackupGatewayApplier for CaddyGatewayProvider {
    fn is_gateway_reachable(&self) -> bool {
        self.inspect_status()
            .map(|st| {
                matches!(
                    st.admin_api_status,
                    locops_core::domain::AdminApiStatus::Reachable { .. }
                ) || st.service_status == locops_core::domain::ServiceStatus::Running
            })
            .unwrap_or(false)
    }

    fn render_caddyfile(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        self.render_caddyfile_preview(active_routes, custom_certs)
    }

    fn validate_candidate_routes(
        &self,
        active_routes: &[Route],
    ) -> Result<ValidationOutcome, AppError> {
        self.validate_candidate(active_routes)
    }

    fn apply_candidate_routes(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_with_custom_certs(active_routes, custom_certs)
    }

    fn apply_candidate_routes_with_pems(
        &self,
        active_routes: &[Route],
        _custom_certs: &HashMap<String, (String, String)>,
        custom_cert_pems: &HashMap<String, locops_gateway::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_with_custom_cert_pems(active_routes, custom_cert_pems)
    }

    fn rollback_gateway(&self) -> Result<(), AppError> {
        self.rollback(None).map(|_| ())
    }
}

use locops_core::current_epoch_s;

fn current_platform_name() -> &'static str {
    std::env::consts::OS
}

fn settings_to_snapshot(s: &AppSettings) -> BackupSettingsSnapshot {
    BackupSettingsSnapshot {
        schema_version: s.schema_version,
        locale: s.locale.clone(),
        theme_id: s.theme_id.clone(),
        density: s.density.clone(),
        minimize_to_tray: s.minimize_to_tray,
        caddy_binary_path: s.caddy_binary_path.clone(),
        notifications: BackupNotificationSettings {
            enabled: s.notifications.enabled,
            desktop_alerts: s.notifications.desktop_alerts,
            gateway_events: s.notifications.gateway_events,
            project_events: s.notifications.project_events,
            certificate_expiry: s.notifications.certificate_expiry,
        },
        backup_retention_count: Some(s.backup_retention_count),
        check_updates_on_startup: Some(s.check_updates_on_startup),
    }
}

fn snapshot_to_settings(s: &BackupSettingsSnapshot) -> AppSettings {
    AppSettings {
        schema_version: crate::settings::SETTINGS_SCHEMA_VERSION,
        locale: s.locale.clone(),
        theme_id: s.theme_id.clone(),
        density: s.density.clone(),
        minimize_to_tray: s.minimize_to_tray,
        caddy_binary_path: s.caddy_binary_path.clone(),
        notifications: NotificationSettings {
            enabled: s.notifications.enabled,
            desktop_alerts: s.notifications.desktop_alerts,
            gateway_events: s.notifications.gateway_events,
            project_events: s.notifications.project_events,
            certificate_expiry: s.notifications.certificate_expiry,
        },
        backup_retention_count: s
            .backup_retention_count
            .unwrap_or(DEFAULT_BACKUP_RETENTION_COUNT),
        check_updates_on_startup: s.check_updates_on_startup.unwrap_or(false),
    }
}

/// Reads up to `MAX_BACKUP_FILE_BYTES` cleanly from `path`, refusing symlinks and oversized files.
pub fn read_bounded_backup_file(path: &Path) -> Result<Vec<u8>, AppError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AppError::io(format!(
            "Failed inspecting backup file '{}': {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(
            "Refusing to read symbolic link as a backup file",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(AppError::validation(
            "Selected backup path is not a regular file",
        ));
    }
    if meta.len() > MAX_BACKUP_FILE_BYTES as u64 {
        return Err(AppError::validation(format!(
            "Backup file exceeds maximum allowed size of {} MiB",
            MAX_BACKUP_FILE_BYTES / (1024 * 1024)
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts.open(path).map_err(|e| {
        AppError::io(format!(
            "Failed opening backup file '{}': {e}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_BACKUP_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            AppError::io(format!(
                "Failed reading backup file '{}': {e}",
                path.display()
            ))
        })?;

    if bytes.is_empty() {
        return Err(AppError::validation("Selected backup file is empty"));
    }
    if bytes.len() > MAX_BACKUP_FILE_BYTES {
        return Err(AppError::validation(format!(
            "Backup file exceeds maximum allowed size of {} MiB",
            MAX_BACKUP_FILE_BYTES / (1024 * 1024)
        )));
    }
    Ok(bytes)
}

/// Atomically writes serialized backup JSON bytes to `target_path` with `0o600` permissions on Unix.
pub fn write_atomic_backup_file(target_path: &Path, content: &[u8]) -> Result<(), AppError> {
    locops_platform::fs_atomic::write_atomic_bytes(target_path, content, Some(0o600))
}

fn write_atomic_certificate_pem(cert_path: &Path, pem_content: &str) -> Result<(), AppError> {
    locops_platform::fs_atomic::write_atomic_bytes(cert_path, pem_content.as_bytes(), None)
}

fn read_confined_certificate_pem(cert: &CertificateMetadata, certs_dir: &Path) -> Option<String> {
    let raw_path = cert.cert_path.as_deref()?;
    let Ok(canonical_dir) = fs::canonicalize(certs_dir) else {
        return None;
    };
    let path = PathBuf::from(raw_path);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return None;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 262_144 {
        return None;
    }
    let Ok(canonical_file) = fs::canonicalize(&path) else {
        return None;
    };
    if !canonical_file.starts_with(&canonical_dir) {
        return None;
    }
    fs::read_to_string(&canonical_file).ok()
}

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

fn parse_and_verify_bundle_bytes(bytes: &[u8]) -> Result<(LocOpsBackupBundle, bool), AppError> {
    if bytes.len() > MAX_BACKUP_FILE_BYTES {
        return Err(AppError::validation(format!(
            "Backup file exceeds maximum allowed size of {} MiB",
            MAX_BACKUP_FILE_BYTES / (1024 * 1024)
        )));
    }
    let bundle: LocOpsBackupBundle = serde_json::from_slice(bytes)
        .map_err(|e| AppError::validation(format!("Invalid LocOps backup JSON file: {e}")))?;

    validate_backup_bundle_schema(&bundle)?;
    let computed_sha = compute_canonical_payload_sha256(&bundle.payload)?;
    let integrity_valid = computed_sha.eq_ignore_ascii_case(bundle.payload_sha256.trim());
    Ok((bundle, integrity_valid))
}

fn decrypt_optional_secrets(
    bundle: &LocOpsBackupBundle,
    passphrase: Option<&str>,
) -> (Option<BackupSecretsPayload>, Option<String>) {
    let Some(ref envelope) = bundle.encrypted_secrets else {
        return (None, None);
    };
    let Some(pass) = passphrase.filter(|s| !s.trim().is_empty()) else {
        return (None, None);
    };

    match decrypt_backup_secrets(
        envelope,
        pass,
        bundle.schema_version,
        bundle.created_at_epoch_s,
    ) {
        Ok(secrets) => (Some(secrets), None),
        Err(err) => (None, Some(err.message)),
    }
}

fn header_secret_map_from_payload(secrets: &BackupSecretsPayload) -> DecryptedHeaderSecretMap {
    secrets
        .sensitive_route_headers
        .iter()
        .map(|h| {
            (
                (
                    h.route_id.clone(),
                    h.header_name.to_ascii_lowercase(),
                    h.direction,
                ),
                h.value.clone(),
            )
        })
        .collect()
}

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

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
