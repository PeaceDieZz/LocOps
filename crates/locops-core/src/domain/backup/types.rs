use serde::{Deserialize, Serialize};

use crate::domain::config_history::{ConfigDiffReport, RouteFirewallRuleSnapshot};
use crate::domain::dns::DomainKind;
use crate::domain::models::{HeaderDirection, RouteStatus, TlsMode};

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
