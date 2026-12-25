//! Pure domain models, validation, redaction, and preview diff calculation for Backup & Restore (LOC-0071).
//!
//! Security & compatibility invariants:
//! - Plaintext backups NEVER contain TLS private keys or unredacted sensitive route header values.
//! - Untrusted backup bundles are strictly bounded and structurally validated prior to preview or restore.
//! - Masked `[REDACTED]` placeholders are never persisted as literal header values during restore.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::application::diagnostics_service::is_sensitive_header_name;
use crate::domain::config_history::{
    compute_config_diff, redact_caddyfile_sensitive_headers, ConfigDiffMeta, ConfigDiffReport,
    DomainSnapshotItem, ManagedStateSnapshot, ProjectSnapshotItem, RouteFirewallRuleSnapshot,
    RouteSnapshotItem, MANAGED_STATE_SCHEMA_VERSION,
};
use crate::domain::dns::{DomainKind, DomainRegistryEntry};
use crate::domain::errors::DomainError;
use crate::domain::models::{
    normalize_project_icon, normalize_project_icon_color, DomainName, HeaderDirection, HeaderRule,
    Project, ProjectId, Route, RouteId, RouteStatus, TlsMode, UpstreamTarget,
};

/// Current backup bundle schema version.
pub const BACKUP_SCHEMA_VERSION: u32 = 1;

/// Hard upper bound (5 MiB) for imported `.locops-backup.json` files.
pub const MAX_BACKUP_FILE_BYTES: usize = 5 * 1024 * 1024;

/// Minimum passphrase length required when exporting encrypted secrets.
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 12;

/// Placeholder string written instead of sensitive header values in plaintext exports.
pub const REDACTED_HEADER_PLACEHOLDER: &str = "[REDACTED]";

/// Default retained automatic pre-migration / pre-restore backup snapshots in `backups/`.
pub const DEFAULT_BACKUP_RETENTION_COUNT: u32 = 20;
/// Minimum allowed automatic backup retention count.
pub const MIN_BACKUP_RETENTION_COUNT: u32 = 3;
/// Maximum allowed automatic backup retention count.
pub const MAX_BACKUP_RETENTION_COUNT: u32 = 100;

const MAX_BACKUP_PROJECTS: usize = 500;
const MAX_BACKUP_ROUTES: usize = 2_000;
const MAX_BACKUP_DOMAINS: usize = 2_000;
const MAX_BACKUP_SAVED_CONFIGS: usize = 200;
const MAX_BACKUP_CERTIFICATES: usize = 200;
const MAX_BACKUP_FIREWALL_RULES: usize = 2_000;

fn default_true() -> bool {
    true
}

/// Notification channel preferences snapshot inside a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNotificationSettings {
    pub enabled: bool,
    pub desktop_alerts: bool,
    pub gateway_events: bool,
    pub project_events: bool,
    pub certificate_expiry: bool,
}

/// Application settings snapshot inside a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSettingsSnapshot {
    pub schema_version: u32,
    pub locale: String,
    pub theme_id: String,
    pub density: String,
    pub minimize_to_tray: bool,
    pub caddy_binary_path: Option<String>,
    pub notifications: BackupNotificationSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_retention_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_updates_on_startup: Option<bool>,
}

/// Portable project record stored in a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProjectItem {
    pub id: String,
    pub name: String,
    pub root_path: Option<String>,
    pub icon: String,
    pub icon_color: String,
    pub sort_order: i64,
    pub created_at_epoch_s: u64,
}

/// Custom route header item stored in plaintext backup payload (sensitive values redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRouteHeaderItem {
    pub name: String,
    pub value: String,
    pub direction: HeaderDirection,
    pub redacted: bool,
}

/// Portable reverse-proxy route record stored in a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRouteItem {
    pub id: String,
    pub project_id: String,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: TlsMode,
    pub status: RouteStatus,
    pub websocket_support: bool,
    pub custom_headers: Vec<BackupRouteHeaderItem>,
    pub created_at_epoch_s: u64,
}

/// Portable Domain Registry record stored in a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDomainItem {
    pub domain: String,
    pub kind: DomainKind,
    pub expected_ip: Option<String>,
    pub assigned_route_id: Option<String>,
    pub assigned_project_id: Option<String>,
    pub notes: Option<String>,
    pub created_at_epoch_s: u64,
}

/// Redacted saved Gateway configuration profile stored in a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSavedConfigItem {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source_format: String,
    pub raw_content: String,
    #[serde(default)]
    pub routes: Vec<BackupRouteItem>,
    pub preserved_directives: Vec<String>,
    pub config_hash: String,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
}

/// Public metadata and public X.509 PEM for a user-imported custom TLS certificate.
///
/// Private key material is NEVER stored here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCertificateItem {
    pub id: String,
    pub subject_cn: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_before_epoch_s: i64,
    pub not_after_epoch_s: i64,
    pub serial_number: String,
    pub fingerprint_sha256: String,
    pub key_algorithm: String,
    pub certificate_pem: String,
    pub has_encrypted_private_key: bool,
    pub created_at_epoch_s: i64,
}

/// Authenticated Argon2id + AES-256-GCM envelope storing opted-in exported secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecretsEnvelope {
    pub format_version: u32,
    pub algorithm: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub tls_key_count: usize,
    pub sensitive_header_count: usize,
}

/// Cleartext (secret-redacted) configuration sections inside a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupPayload {
    pub settings: Option<BackupSettingsSnapshot>,
    pub projects: Vec<BackupProjectItem>,
    pub routes: Vec<BackupRouteItem>,
    pub domains: Vec<BackupDomainItem>,
    pub saved_configs: Vec<BackupSavedConfigItem>,
    pub certificates: Vec<BackupCertificateItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_firewall_rules: Vec<RouteFirewallRuleSnapshot>,
}

/// Root versioned `.locops-backup.json` bundle document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocOpsBackupBundle {
    pub schema_version: u32,
    pub app_version: String,
    pub created_at_epoch_s: u64,
    pub source_platform: String,
    pub includes_encrypted_secrets: bool,
    pub payload_sha256: String,
    pub payload: BackupPayload,
    pub encrypted_secrets: Option<EncryptedSecretsEnvelope>,
}

/// Section selection options when exporting a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExportSections {
    pub include_settings: bool,
    pub include_managed_config: bool,
    pub include_saved_configs: bool,
    pub include_certificates: bool,
}

impl Default for BackupExportSections {
    fn default() -> Self {
        Self {
            include_settings: true,
            include_managed_config: true,
            include_saved_configs: true,
            include_certificates: true,
        }
    }
}

/// Strategy when restoring records from a backup bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRestoreMode {
    /// Preserves unrelated local entities while adding/updating matching records.
    #[default]
    Merge,
    /// Replaces all local records inside each selected restore section.
    Replace,
}

/// Section selection and execution flags during import preview and apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreSections {
    pub restore_settings: bool,
    pub restore_managed_config: bool,
    pub restore_saved_configs: bool,
    pub restore_certificates: bool,
    pub restore_secrets: bool,
    pub apply_to_gateway: bool,
    #[serde(default = "default_true")]
    pub restore_firewall_rules: bool,
}

impl Default for BackupRestoreSections {
    fn default() -> Self {
        Self {
            restore_settings: true,
            restore_managed_config: true,
            restore_saved_configs: true,
            restore_certificates: true,
            restore_secrets: true,
            apply_to_gateway: true,
            restore_firewall_rules: true,
        }
    }
}

/// Severity level for backup compatibility / migration warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupWarningSeverity {
    Info,
    Warning,
    Blocking,
}

/// Machine-readable warning classification codes for localized UI presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupWarningCode {
    UnsupportedSchemaVersion,
    IntegrityMismatch,
    CrossPlatformMigration,
    CaddyBinaryPathCleared,
    MissingProjectRootPath,
    RedactedHeadersSkipped,
    EncryptedSecretsLocked,
    InvalidPassphrase,
    CertificateMissingPrivateKey,
    ReplaceModeDestructive,
}

/// Structured warning surfaced in backup import preview and restore outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCompatibilityWarning {
    pub severity: BackupWarningSeverity,
    pub code: BackupWarningCode,
    pub message: String,
    pub subject: Option<String>,
}

/// Conflict detected between a backup bundle record and an existing local record during `Merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupConflictItem {
    pub entity_kind: String,
    pub identifier: String,
    pub resolution: String,
    pub details: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Single setting value change for import preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSettingsDiffItem {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Read-only preview returned after parsing, validating, and diffing a backup bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupImportPreview {
    pub schema_version: u32,
    pub app_version: String,
    pub created_at_epoch_s: u64,
    pub source_platform: String,
    pub current_platform: String,
    pub integrity_valid: bool,
    pub includes_encrypted_secrets: bool,
    pub secrets_locked: bool,
    pub secrets_unlocked: bool,
    pub unlocked_tls_keys_count: usize,
    pub unlocked_sensitive_headers_count: usize,
    pub has_settings: bool,
    pub has_managed_config: bool,
    pub has_saved_configs: bool,
    pub has_certificates: bool,
    pub restore_mode: BackupRestoreMode,
    pub sections: BackupRestoreSections,
    pub config_diff: Option<ConfigDiffReport>,
    pub settings_diff: Vec<BackupSettingsDiffItem>,
    pub saved_configs_added: usize,
    pub saved_configs_updated: usize,
    pub saved_configs_removed: usize,
    pub certificates_to_import: usize,
    #[serde(default)]
    pub firewall_rules_count: usize,
    #[serde(default)]
    pub missing_firewall_rules_count: usize,
    pub conflicts: Vec<BackupConflictItem>,
    pub warnings: Vec<BackupCompatibilityWarning>,
    pub can_apply: bool,
}

/// Outcome returned after applying or rolling back a backup restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreOutcome {
    pub restored: bool,
    pub pre_restore_db_backup_path: Option<String>,
    pub pre_restore_snapshot_id: Option<String>,
    pub settings_restored: bool,
    pub projects_restored: usize,
    pub routes_restored: usize,
    pub domains_restored: usize,
    pub saved_configs_restored: usize,
    pub certificates_restored: usize,
    pub secrets_restored: usize,
    pub caddy_applied: bool,
    pub rollback_performed: bool,
    #[serde(default)]
    pub firewall_restored_ports: Vec<u16>,
    #[serde(default)]
    pub firewall_warning: Option<String>,
    pub warnings: Vec<BackupCompatibilityWarning>,
    pub message: String,
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_route(id: RouteId, project_id: ProjectId, domain: &str, secret: &str) -> Route {
        let mut route = Route::new(
            project_id,
            DomainName::parse(domain).unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::InternalCa,
            1_700_000_000,
        );
        route.id = id;
        route.status = RouteStatus::Active;
        route.custom_headers = vec![
            HeaderRule::new("Authorization", secret, HeaderDirection::Request),
            HeaderRule::new("X-Public-Env", "staging", HeaderDirection::Response),
        ];
        route
    }

    #[test]
    fn redacts_sensitive_route_headers_in_plaintext_payload() {
        let proj = Project::new("Web", None, 1_700_000_000).unwrap();
        let route = sample_route(
            RouteId::new(),
            proj.id,
            "api.localhost",
            "Bearer top-secret",
        );

        let (item, secrets) = redact_route_for_backup(&route);
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].0, "Authorization");
        assert_eq!(secrets[0].2, "Bearer top-secret");

        let serialized = serde_json::to_string(&item).unwrap();
        assert!(!serialized.contains("top-secret"));
        assert!(serialized.contains(REDACTED_HEADER_PLACEHOLDER));
        assert!(serialized.contains("staging"));
    }

    #[test]
    fn materialize_never_imports_literal_redacted_placeholder() {
        let proj = Project::new("Web", None, 1_700_000_000).unwrap();
        let route_id = RouteId::new();
        let existing = sample_route(route_id, proj.id, "api.localhost", "Bearer local-token");
        let (backup_item, _) = redact_route_for_backup(&existing);

        // Merge with existing local route preserves the local real secret
        let (merged, skipped_merge) = materialize_imported_routes(
            std::slice::from_ref(&backup_item),
            std::slice::from_ref(&existing),
            BackupRestoreMode::Merge,
            None,
        );
        assert_eq!(skipped_merge, 0);
        assert_eq!(
            merged[0]
                .custom_headers
                .iter()
                .find(|h| h.name == "Authorization")
                .unwrap()
                .value,
            "Bearer local-token"
        );

        // Replace without unlocked secrets drops sensitive header instead of injecting [REDACTED]
        let (replaced, skipped_replace) = materialize_imported_routes(
            &[backup_item],
            &[existing],
            BackupRestoreMode::Replace,
            None,
        );
        assert_eq!(skipped_replace, 1);
        assert!(replaced[0]
            .custom_headers
            .iter()
            .all(|h| h.value != REDACTED_HEADER_PLACEHOLDER));
        assert_eq!(replaced[0].custom_headers.len(), 1);
        assert_eq!(replaced[0].custom_headers[0].name, "X-Public-Env");
    }

    #[test]
    fn validates_schema_version_and_path_compatibility() {
        let bundle = LocOpsBackupBundle {
            schema_version: 99,
            app_version: "0.1.0".to_string(),
            created_at_epoch_s: 1_700_000_000,
            source_platform: "windows".to_string(),
            includes_encrypted_secrets: false,
            payload_sha256: "abc".to_string(),
            payload: BackupPayload::default(),
            encrypted_secrets: None,
        };
        assert!(validate_backup_bundle_schema(&bundle).is_err());

        assert!(is_cross_platform_path_incompatible(
            "windows",
            "linux",
            r"C:\tools\caddy.exe"
        ));
        assert!(is_cross_platform_path_incompatible(
            "linux",
            "windows",
            "/usr/local/bin/caddy"
        ));
        assert!(!is_cross_platform_path_incompatible(
            "windows",
            "windows",
            r"C:\tools\caddy.exe"
        ));
    }

    #[test]
    fn sanitizes_sensitive_headers_in_caddyfile_and_json_saved_configs() {
        let caddy = sanitize_saved_config_content_for_backup(
            "caddyfile",
            "api.localhost {\n\treverse_proxy 127.0.0.1:8080 {\n\t\theader_up Authorization \"Bearer abc123\"\n\t}\n}\n",
        );
        assert!(!caddy.contains("abc123"));
        assert!(caddy.contains(REDACTED_HEADER_PLACEHOLDER));

        let json_raw = r#"{
            "apps": {
                "http": {
                    "routes": [{
                        "handle": [{
                            "handler": "reverse_proxy",
                            "headers": {
                                "request": {
                                    "set": {
                                        "Authorization": ["Bearer json-secret-xyz"],
                                        "X-Trace": ["ok-public"]
                                    }
                                }
                            }
                        }]
                    }]
                }
            }
        }"#;
        let json_clean = sanitize_saved_config_content_for_backup("json", json_raw);
        assert!(!json_clean.contains("json-secret-xyz"));
        assert!(json_clean.contains(REDACTED_HEADER_PLACEHOLDER));
        assert!(json_clean.contains("ok-public"));

        // Nested sensitive object keys & unparseable JSON fail-closed check
        let nested_json = r#"{
            "authentication": {
                "providers": {
                    "http_basic": {
                        "accounts": [{ "password": "nested-password-999" }]
                    }
                }
            },
            "auth_headers": {
                "Authorization": ["Bearer nested-bearer-888"]
            }
        }"#;
        let nested_clean = sanitize_saved_config_content_for_backup("json", nested_json);
        assert!(!nested_clean.contains("nested-password-999"));
        assert!(!nested_clean.contains("nested-bearer-888"));

        let broken_json = "{\"token\": \"leaked-raw-secret\", broken}";
        let broken_clean = sanitize_saved_config_content_for_backup("json", broken_json);
        assert!(!broken_clean.contains("leaked-raw-secret"));
    }

    #[test]
    fn rejects_caddyfile_injection_and_malformed_schema_inputs() {
        let proj = Project::new("Core", None, 100).unwrap();
        let mut route = sample_route(RouteId::new(), proj.id, "api.localhost", "ok");
        route.custom_headers.clear();
        let (mut route_item, _) = redact_route_for_backup(&route);

        let make_bundle =
            |r: BackupRouteItem, cert: Option<BackupCertificateItem>| LocOpsBackupBundle {
                schema_version: BACKUP_SCHEMA_VERSION,
                app_version: "0.1.0".to_string(),
                created_at_epoch_s: 100,
                source_platform: "windows".to_string(),
                includes_encrypted_secrets: false,
                payload_sha256: "abc".to_string(),
                payload: BackupPayload {
                    settings: None,
                    projects: vec![BackupProjectItem {
                        id: proj.id.to_string(),
                        name: proj.name.clone(),
                        root_path: None,
                        icon: proj.icon.clone(),
                        icon_color: proj.icon_color.clone(),
                        sort_order: 0,
                        created_at_epoch_s: 100,
                    }],
                    routes: vec![r],
                    domains: Vec::new(),
                    saved_configs: Vec::new(),
                    certificates: cert.into_iter().collect(),
                    route_firewall_rules: Vec::new(),
                },
                encrypted_secrets: None,
            };

        // Target host newline/brace injection
        route_item.target_host = "127.0.0.1\n}\n:8088 { file_server / }".to_string();
        assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

        // Header name whitespace / quote injection
        route_item.target_host = "127.0.0.1".to_string();
        route_item.custom_headers = vec![BackupRouteHeaderItem {
            name: "X-Test {bad}".to_string(),
            value: "ok".to_string(),
            direction: HeaderDirection::Request,
            redacted: false,
        }];
        assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

        // Header value quote breakout
        route_item.custom_headers = vec![BackupRouteHeaderItem {
            name: "X-Test".to_string(),
            value: "foo\" } evil {".to_string(),
            direction: HeaderDirection::Request,
            redacted: false,
        }];
        assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

        // Orphan project_id reference
        route_item.custom_headers.clear();
        route_item.project_id = ProjectId::new().to_string();
        assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

        // Multi-block PEM containing embedded PRIVATE KEY inside certificate_pem
        route_item.project_id = proj.id.to_string();
        let bad_cert = BackupCertificateItem {
            id: "cert-1".to_string(),
            subject_cn: "test.local".to_string(),
            sans: Vec::new(),
            issuer: "Issuer".to_string(),
            not_before_epoch_s: 100,
            not_after_epoch_s: 200,
            serial_number: "01".to_string(),
            fingerprint_sha256: "AA:BB".to_string(),
            key_algorithm: "RSA".to_string(),
            certificate_pem: "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n-----END CERTIFICATE-----".to_string(),
            has_encrypted_private_key: false,
            created_at_epoch_s: 100,
        };
        assert!(validate_backup_bundle_schema(&make_bundle(route_item, Some(bad_cert))).is_err());
    }

    #[test]
    fn preview_computes_cross_platform_diff_conflicts_and_unlocked_secret_headers() {
        let proj = Project::new("Web", None, 100).unwrap();
        let local_route = sample_route(RouteId::new(), proj.id, "api.localhost", "Bearer local");
        let imported_route = sample_route(
            local_route.id,
            proj.id,
            "api.localhost",
            "Bearer new-secret",
        );
        let (backup_route, _) = redact_route_for_backup(&imported_route);

        let mut decrypted = DecryptedHeaderSecretMap::new();
        decrypted.insert(
            (
                imported_route.id.to_string(),
                "authorization".to_string(),
                HeaderDirection::Request,
            ),
            "Bearer new-secret".to_string(),
        );

        let (mat, skipped) = materialize_imported_routes(
            std::slice::from_ref(&backup_route),
            std::slice::from_ref(&local_route),
            BackupRestoreMode::Merge,
            Some(&decrypted),
        );
        assert_eq!(skipped, 0);
        assert_eq!(mat[0].custom_headers[0].value, "Bearer new-secret");

        let bundle = LocOpsBackupBundle {
            schema_version: BACKUP_SCHEMA_VERSION,
            app_version: "0.1.0".to_string(),
            created_at_epoch_s: 1_700_000_000,
            source_platform: "windows".to_string(),
            includes_encrypted_secrets: true,
            payload_sha256: "1234567890abcdef".to_string(),
            payload: BackupPayload {
                settings: Some(BackupSettingsSnapshot {
                    schema_version: 1,
                    locale: "ru-RU".to_string(),
                    theme_id: "locops-graphite".to_string(),
                    density: "compact".to_string(),
                    minimize_to_tray: true,
                    caddy_binary_path: Some(r"C:\caddy\caddy.exe".to_string()),
                    notifications: BackupNotificationSettings {
                        enabled: true,
                        desktop_alerts: true,
                        gateway_events: true,
                        project_events: true,
                        certificate_expiry: true,
                    },
                    backup_retention_count: None,
                    check_updates_on_startup: None,
                }),
                projects: vec![BackupProjectItem {
                    id: proj.id.to_string(),
                    name: proj.name.clone(),
                    root_path: None,
                    icon: proj.icon.clone(),
                    icon_color: proj.icon_color.clone(),
                    sort_order: 0,
                    created_at_epoch_s: 100,
                }],
                routes: vec![backup_route],
                domains: Vec::new(),
                saved_configs: vec![BackupSavedConfigItem {
                    id: "cfg-new".to_string(),
                    name: "NewPreset".to_string(),
                    description: None,
                    source_format: "caddyfile".to_string(),
                    raw_content: "api.localhost { reverse_proxy 127.0.0.1:8080 }".to_string(),
                    routes: Vec::new(),
                    preserved_directives: Vec::new(),
                    config_hash: "h".to_string(),
                    created_at_epoch_s: 100,
                    updated_at_epoch_s: 100,
                }],
                certificates: Vec::new(),
                route_firewall_rules: Vec::new(),
            },
            encrypted_secrets: Some(EncryptedSecretsEnvelope {
                format_version: 1,
                algorithm: "argon2id-aes256gcm-v1".to_string(),
                kdf_memory_kib: 19_456,
                kdf_iterations: 2,
                kdf_parallelism: 1,
                salt_b64: "s".to_string(),
                nonce_b64: "n".to_string(),
                ciphertext_b64: "c".to_string(),
                tls_key_count: 0,
                sensitive_header_count: 1,
            }),
        };

        let cur_settings = BackupSettingsSnapshot {
            schema_version: 2,
            locale: "en-US".to_string(),
            theme_id: "locops-graphite".to_string(),
            density: "comfortable".to_string(),
            minimize_to_tray: true,
            caddy_binary_path: None,
            notifications: BackupNotificationSettings {
                enabled: true,
                desktop_alerts: true,
                gateway_events: true,
                project_events: true,
                certificate_expiry: true,
            },
            backup_retention_count: Some(DEFAULT_BACKUP_RETENTION_COUNT),
            check_updates_on_startup: Some(false),
        };

        let existing_saved = BTreeSet::from(["cfg-old".to_string()]);
        let preview = build_backup_import_preview(BackupPreviewInput {
            bundle: &bundle,
            integrity_valid: true,
            current_platform: "linux",
            restore_mode: BackupRestoreMode::Merge,
            sections: BackupRestoreSections::default(),
            current_settings: &cur_settings,
            current_projects: &[proj],
            current_routes: &[local_route],
            current_domains: &[],
            current_caddyfile: "",
            candidate_caddyfile_fn: &|_| {
                "api.localhost {\n reverse_proxy 127.0.0.1:8080\n}".to_string()
            },
            existing_saved_config_ids: &existing_saved,
            existing_custom_cert_fingerprints: &BTreeSet::new(),
            existing_firewall_rule_ids: &BTreeSet::new(),
            missing_project_root_paths: &[],
            decrypted_headers: Some(&decrypted),
            unlocked_tls_keys_count: 0,
            unlocked_sensitive_headers_count: 1,
            passphrase_error: None,
        });

        assert!(preview.can_apply);
        assert!(preview.secrets_unlocked);
        assert_eq!(preview.saved_configs_added, 1);
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.code == BackupWarningCode::CaddyBinaryPathCleared));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.code == BackupWarningCode::CrossPlatformMigration));
        assert!(!preview.conflicts.is_empty());
        assert!(preview.config_diff.is_some());
        assert!(preview.settings_diff.iter().any(|d| d.field == "locale"));
        assert!(!preview
            .settings_diff
            .iter()
            .any(|d| d.field == "backup_retention_count"));

        // Verify compute_settings_diff detects changes in backup_retention_count
        let mut custom_snap = cur_settings.clone();
        custom_snap.backup_retention_count = Some(50);
        let (_, diff_rows, _) =
            compute_settings_diff(&cur_settings, &custom_snap, "windows", "windows");
        assert!(diff_rows
            .iter()
            .any(|d| d.field == "backup_retention_count" && d.before == "20" && d.after == "50"));

        // Verify validate_backup_bundle_schema rejects v3 settings & out-of-range backupRetentionCount (3..=100)
        let mut bad_ver_bundle = bundle.clone();
        bad_ver_bundle
            .payload
            .settings
            .as_mut()
            .unwrap()
            .schema_version = 3;
        assert!(validate_backup_bundle_schema(&bad_ver_bundle).is_err());

        for invalid_ret in [2, 101] {
            let mut bad_ret_bundle = bundle.clone();
            bad_ret_bundle
                .payload
                .settings
                .as_mut()
                .unwrap()
                .backup_retention_count = Some(invalid_ret);
            assert!(
                validate_backup_bundle_schema(&bad_ret_bundle).is_err(),
                "retention {invalid_ret} must be rejected"
            );
        }
    }

    #[test]
    fn route_firewall_rules_backward_compat_validation_and_preview_counts() {
        use crate::domain::firewall::FirewallAction;
        use crate::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};

        // 1. Old backup JSON without `route_firewall_rules` or `restore_firewall_rules` deserializes cleanly
        let legacy_json = r#"{
            "settings": null,
            "projects": [],
            "routes": [],
            "domains": [],
            "saved_configs": [],
            "certificates": []
        }"#;
        let legacy_payload: BackupPayload =
            serde_json::from_str(legacy_json).expect("legacy BackupPayload must deserialize");
        assert!(legacy_payload.route_firewall_rules.is_empty());

        let legacy_sections_json = r#"{
            "restore_settings": true,
            "restore_managed_config": true,
            "restore_saved_configs": true,
            "restore_certificates": true,
            "restore_secrets": true,
            "apply_to_gateway": true
        }"#;
        let legacy_sections: BackupRestoreSections = serde_json::from_str(legacy_sections_json)
            .expect("legacy BackupRestoreSections must deserialize");
        assert!(legacy_sections.restore_firewall_rules);

        // 2. Empty `route_firewall_rules` is omitted from serialized JSON (preserves existing bundle checksums)
        let serialized = serde_json::to_string(&legacy_payload).unwrap();
        assert!(!serialized.contains("route_firewall_rules"));

        // 3. Schema validation accepts valid firewall rules and rejects malformed ones
        let rid = RouteId::new();
        let pid = ProjectId::new();
        let valid_rule = RouteFirewallRuleSnapshot {
            rule_id: format!("locops-route-{}-port-8443", rid),
            route_id: rid.to_string(),
            display_name: "LocOps Route 8443".to_string(),
            direction: RuleDirection::Inbound,
            action: FirewallAction::Allow,
            protocol: TransportProtocol::Tcp,
            port: 8443,
            profile: FirewallProfile::Private,
            remote_ips: vec!["127.0.0.1".to_string()],
        };
        let mut bundle = LocOpsBackupBundle {
            schema_version: BACKUP_SCHEMA_VERSION,
            app_version: "0.1.0".to_string(),
            created_at_epoch_s: 100,
            source_platform: "windows".to_string(),
            includes_encrypted_secrets: false,
            payload_sha256: "abc".to_string(),
            payload: BackupPayload {
                route_firewall_rules: vec![
                    valid_rule.clone(),
                    RouteFirewallRuleSnapshot {
                        rule_id: format!("locops-route-{}-port-9443", rid),
                        port: 9443,
                        ..valid_rule.clone()
                    },
                ],
                ..BackupPayload::default()
            },
            encrypted_secrets: None,
        };
        assert!(validate_backup_bundle_schema(&bundle).is_ok());

        // Reject port 0
        let mut bad_port = bundle.clone();
        bad_port.payload.route_firewall_rules[0].port = 0;
        assert!(validate_backup_bundle_schema(&bad_port).is_err());

        // Reject empty rule_id
        let mut bad_id = bundle.clone();
        bad_id.payload.route_firewall_rules[0].rule_id = "   ".to_string();
        assert!(validate_backup_bundle_schema(&bad_id).is_err());

        // 4. Preview accurately counts total and missing firewall rules
        let cur_settings = BackupSettingsSnapshot {
            schema_version: 2,
            locale: "en-US".to_string(),
            theme_id: "locops-graphite".to_string(),
            density: "comfortable".to_string(),
            minimize_to_tray: true,
            caddy_binary_path: None,
            notifications: BackupNotificationSettings {
                enabled: true,
                desktop_alerts: true,
                gateway_events: true,
                project_events: true,
                certificate_expiry: true,
            },
            backup_retention_count: Some(DEFAULT_BACKUP_RETENTION_COUNT),
            check_updates_on_startup: None,
        };
        let existing_fw = BTreeSet::from([valid_rule.rule_id.clone()]);
        let preview = build_backup_import_preview(BackupPreviewInput {
            bundle: &bundle,
            integrity_valid: true,
            current_platform: "windows",
            restore_mode: BackupRestoreMode::Merge,
            sections: BackupRestoreSections::default(),
            current_settings: &cur_settings,
            current_projects: &[],
            current_routes: &[],
            current_domains: &[],
            current_caddyfile: "",
            candidate_caddyfile_fn: &|_| String::new(),
            existing_saved_config_ids: &BTreeSet::new(),
            existing_custom_cert_fingerprints: &BTreeSet::new(),
            existing_firewall_rule_ids: &existing_fw,
            missing_project_root_paths: &[],
            decrypted_headers: None,
            unlocked_tls_keys_count: 0,
            unlocked_sensitive_headers_count: 0,
            passphrase_error: None,
        });
        assert!(preview.has_managed_config);
        assert_eq!(preview.firewall_rules_count, 2);
        assert_eq!(preview.missing_firewall_rules_count, 1);
        let _ = pid;
        bundle.payload.route_firewall_rules.clear();
    }
}
