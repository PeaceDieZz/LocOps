use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use locops_core::domain::backup::{
    validate_backup_bundle_schema, BackupNotificationSettings, BackupSettingsSnapshot,
    DecryptedHeaderSecretMap, LocOpsBackupBundle, DEFAULT_BACKUP_RETENTION_COUNT,
    MAX_BACKUP_FILE_BYTES,
};
use locops_core::domain::{AppError, CertificateMetadata};
use locops_secrets::{
    compute_canonical_payload_sha256, decrypt_backup_secrets, BackupSecretsPayload,
};

use crate::settings::{AppSettings, NotificationSettings, SETTINGS_SCHEMA_VERSION};

pub(super) fn current_platform_name() -> &'static str {
    std::env::consts::OS
}

pub(super) fn settings_to_snapshot(s: &AppSettings) -> BackupSettingsSnapshot {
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

pub(super) fn snapshot_to_settings(s: &BackupSettingsSnapshot) -> AppSettings {
    AppSettings {
        schema_version: SETTINGS_SCHEMA_VERSION,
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

pub(super) fn write_atomic_certificate_pem(
    cert_path: &Path,
    pem_content: &str,
) -> Result<(), AppError> {
    locops_platform::fs_atomic::write_atomic_bytes(cert_path, pem_content.as_bytes(), None)
}

pub(super) fn read_confined_certificate_pem(
    cert: &CertificateMetadata,
    certs_dir: &Path,
) -> Option<String> {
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

pub(super) fn parse_and_verify_bundle_bytes(
    bytes: &[u8],
) -> Result<(LocOpsBackupBundle, bool), AppError> {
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

pub(super) fn decrypt_optional_secrets(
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

pub(super) fn header_secret_map_from_payload(
    secrets: &BackupSecretsPayload,
) -> DecryptedHeaderSecretMap {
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
