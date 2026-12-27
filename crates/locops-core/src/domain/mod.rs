//! Core domain module containing business entities, value objects, and domain errors.

pub mod app_error;
pub mod backup;
pub mod certificates;
pub mod config_history;
pub mod diagnostics;
pub mod dns;
pub mod docker;
pub mod errors;
pub mod firewall;
pub mod gateway;
pub mod helper;
pub mod models;
pub mod platform;
pub mod secrets;
pub mod updater;

pub use app_error::{AppError, ErrorCategory, ErrorCode};
pub use backup::{
    build_backup_import_preview, build_backup_snapshot_from_parts, compute_effective_managed_state,
    compute_settings_diff, is_cross_platform_path_incompatible, is_safe_cert_id,
    materialize_imported_domains, materialize_imported_projects, materialize_imported_routes,
    redact_route_for_backup, sanitize_saved_config_content_for_backup,
    validate_backup_bundle_schema, BackupCertificateItem, BackupCompatibilityWarning,
    BackupConflictItem, BackupDomainItem, BackupExportSections, BackupImportPreview,
    BackupNotificationSettings, BackupPayload, BackupPreviewInput, BackupProjectItem,
    BackupRestoreMode, BackupRestoreOutcome, BackupRestoreSections, BackupRouteHeaderItem,
    BackupRouteItem, BackupSavedConfigItem, BackupSettingsDiffItem, BackupSettingsSnapshot,
    BackupWarningCode, BackupWarningSeverity, DecryptedHeaderSecretMap, EncryptedSecretsEnvelope,
    LocOpsBackupBundle, BACKUP_SCHEMA_VERSION, DEFAULT_BACKUP_RETENTION_COUNT,
    MAX_BACKUP_FILE_BYTES, MAX_BACKUP_RETENTION_COUNT, MIN_BACKUP_PASSPHRASE_LEN,
    MIN_BACKUP_RETENTION_COUNT, REDACTED_HEADER_PLACEHOLDER,
};
pub use certificates::{
    CaTrustStatus, CertificateMetadata, CertificateSource, CertificateStatus,
    ImportCertificateCommand,
};
pub use config_history::{
    compute_config_diff, compute_unified_line_diff, format_unified_diff, ConfigDiffMeta,
    ConfigDiffReport, DiffChangeKind, DiffHunk, DiffLine, DomainDiffEntry, DomainSnapshotItem,
    FieldDiff, LineDiffKind, ManagedStateSnapshot, ProjectDiffEntry, ProjectSnapshotItem,
    RouteDiffEntry, RouteFirewallRuleSnapshot, RouteSnapshotItem, MANAGED_STATE_SCHEMA_VERSION,
};
pub use diagnostics::{
    DiagnosticBundle, DiagnosticStageKind, DiagnosticStageResult, DiagnosticStatus,
    FirewallStageSnapshot, GatewayStageSnapshot, HttpProbeDetails, NetworkDiagnosticReport,
    RedactedRouteSummary, RootCauseCode, TcpProbeOutcome, TlsProbeDetails,
};
pub use dns::{
    inspect_managed_hosts_content, plan_hosts_remove, plan_hosts_remove_all_managed,
    plan_hosts_upsert, validate_managed_hosts_domain, DnsDiagnosticResult, DnsIssue, DnsIssueKind,
    DnsQueryStatus, DnsRecord, DnsRecordType, DomainKind, DomainRegistryEntry, HostsFileEntry,
    HostsFileInspection, HostsMutationOutcome, HostsMutationStatus, IssueSeverity,
    ManagedHostsSnapshot, ALLOWED_MANAGED_HOSTS_TLDS, MANAGED_HOSTS_END_MARKER,
    MANAGED_HOSTS_START_MARKER,
};
pub use docker::{
    build_docker_quick_route_suggestion, classify_docker_port_binding,
    sanitize_docker_domain_label, suggest_unique_docker_domain, DockerAvailability,
    DockerBackendKind, DockerContainerSummary, DockerDiscoveryReport, DockerPortBinding,
    DockerPortProtocol, DockerPortReachability, DockerQuickRouteReasonCode,
    DockerQuickRouteSuggestion,
};
pub use errors::DomainError;
pub use firewall::{
    FirewallAction, FirewallOperationKind, FirewallRule, FirewallTransitionRecord,
    ScopedFirewallRule,
};
pub use gateway::{
    AdminApiStatus, CaddyConfigImportPreview, CaddyConfigInspection, CaddyConfigSourceFormat,
    CaddyDiscoveryResult, CaddyLifecycleAssessment, CaddyLifecycleOutcome, ConfigDiagnostic,
    DiagnosticSeverity, GatewayCandidate, GatewayCapabilities, GatewayConfigSnapshot,
    GatewayDiagnostics, GatewayKind, GatewayManagementMode, GatewayProviderInfo, GatewayStatus,
    RollbackOutcome,
};
pub use helper::{
    CallerContext, DeliveredSecretSnapshot, FirewallProfile, HelperError, HelperErrorCode,
    PrivilegedOperation, PrivilegedRequest, PrivilegedResponse, RuleDirection, ServiceAction,
    TransportProtocol, HELPER_PROTOCOL_VERSION,
};
pub use models::{
    is_valid_http_header_name, is_valid_safe_header_value, is_valid_safe_target_host,
    BackendProbeResult, ChangeOperation, ChangeRecord, DomainName, HeaderDirection, HeaderRule,
    Project, ProjectId, Route, RouteId, RoutePreviewResult, RouteStatus, TlsMode, UpstreamTarget,
};
pub use platform::{
    DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus, ProcessInfo,
    ServiceStatus,
};
pub use secrets::{SecretRef, SecretStoreHealth, SecretValue, SECRET_URI_SCHEME};
pub use updater::{
    sanitize_endpoint_display, validate_updater_endpoint_url, validate_updater_pubkey,
    AvailableUpdateInfo, DistributionMode, UpdateDownloadProgress, UpdaterStateKind,
    UpdaterStatusInfo, MAX_UPDATER_CONFIG_VALUE_LEN,
};
