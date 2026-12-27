//! Desktop Backup, Export, Import Preview, and Atomic Restore orchestration (LOC-0071).

mod export;
mod io;
mod preview;
mod restore;
mod types;

pub use export::{
    handle_build_backup_bundle, handle_build_backup_bundle_with_firewall,
    handle_export_backup_to_path,
};
pub use io::{read_bounded_backup_file, write_atomic_backup_file};
pub use preview::{handle_preview_backup_bytes, handle_preview_backup_bytes_with_firewall};
pub use restore::{handle_apply_backup_bytes, handle_apply_backup_bytes_with_firewall};
pub use types::{
    BackupExportOutcome, BackupExportRequest, BackupGatewayApplier, BackupImportActionRequest,
    BackupImportSessionStart, ManagedBackupSessions,
};

#[cfg(test)]
#[allow(unused_imports)]
use crate::paths::AppPaths;
#[cfg(test)]
#[allow(unused_imports)]
use crate::settings::{
    handle_settings_get, handle_settings_update, AppSettings, NotificationSettings,
};
#[cfg(test)]
#[allow(unused_imports)]
use io::current_platform_name;
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::domain::backup::{
    BackupCertificateItem, BackupCompatibilityWarning, BackupDomainItem, BackupExportSections,
    BackupImportPreview, BackupPayload, BackupRestoreMode, BackupRestoreOutcome,
    BackupRestoreSections, BackupSavedConfigItem, BackupWarningCode, BackupWarningSeverity,
    LocOpsBackupBundle, BACKUP_SCHEMA_VERSION, DEFAULT_BACKUP_RETENTION_COUNT,
    MAX_BACKUP_FILE_BYTES,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::domain::{
    AppError, CertificateMetadata, CertificateSource, RouteStatus, SecretRef, SECRET_URI_SCHEME,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::ports::{
    ApplyOutcome, CertificateRepositoryPort, DomainRepositoryPort, ProjectRepositoryPort,
    RouteRepositoryPort, SecretStorePort, ValidationOutcome,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_gateway::CaddyGatewayProvider;
#[cfg(test)]
#[allow(unused_imports)]
use locops_platform::parse_pem_certificate;
#[cfg(test)]
#[allow(unused_imports)]
use locops_secrets::{
    compute_canonical_payload_sha256, encrypt_backup_secrets, BackupRouteHeaderSecret,
    BackupSecretsPayload, BackupTlsKeySecret,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_storage::SqliteStorage;
#[cfg(test)]
#[allow(unused_imports)]
use std::collections::{BTreeSet, HashMap};
#[cfg(test)]
#[allow(unused_imports)]
use std::fs;
#[cfg(test)]
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[cfg(test)]
#[allow(unused_imports)]
use types::MAX_ACTIVE_IMPORT_SESSIONS;

#[cfg(test)]
#[path = "../tests.rs"]
mod tests;
