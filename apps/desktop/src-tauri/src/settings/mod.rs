//! Versioned desktop settings persistence (`settings.json`, schemaVersion = 2)
//! with safe step-by-step up-migrations (`v0 -> v1 -> v2`), pre-migration backups,
//! bounded reads, symlink rejection, and downgrade protection (`ADR-0011`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use chrono::Utc;
use locops_core::domain::app_error::AppError;
use locops_core::domain::backup::{
    DEFAULT_BACKUP_RETENTION_COUNT, MAX_BACKUP_RETENTION_COUNT, MIN_BACKUP_RETENTION_COUNT,
};
use locops_storage::prune_automatic_backups;
use serde::{Deserialize, Serialize};
#[cfg(not(test))]
use tauri::State;

use crate::paths::AppPaths;

static SETTINGS_WRITE_LOCK: Mutex<()> = Mutex::new(());
static SETTINGS_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Current schema version for `<app_config_dir>/settings.json`.
pub const SETTINGS_SCHEMA_VERSION: u32 = 2;

/// Maximum permitted size for `settings.json` (`256 KiB`) to bound untrusted reads.
const MAX_SETTINGS_FILE_BYTES: usize = 256 * 1024;

fn default_true() -> bool {
    true
}

fn default_schema_version() -> u32 {
    SETTINGS_SCHEMA_VERSION
}

fn default_locale() -> String {
    "en-US".to_string()
}

/// Resolves the initial UI locale for a first launch by matching `os_locale`
/// against `available_locales` (exact case-insensitive match first, then primary
/// language subtag prefix match, falling back to `"en-US"`).
#[must_use]
pub fn resolve_initial_locale(os_locale: Option<&str>, available_locales: &[String]) -> String {
    if let Some(raw) = os_locale {
        let normalized = raw.trim().replace('_', "-");
        if !normalized.is_empty() {
            if let Some(exact) = available_locales
                .iter()
                .find(|loc| loc.eq_ignore_ascii_case(&normalized))
            {
                return exact.clone();
            }

            if let Some(lang) = normalized.split('-').next().filter(|s| !s.is_empty()) {
                if let Some(prefix_match) = available_locales.iter().find(|loc| {
                    loc.eq_ignore_ascii_case(lang)
                        || loc
                            .split('-')
                            .next()
                            .is_some_and(|p| p.eq_ignore_ascii_case(lang))
                }) {
                    return prefix_match.clone();
                }
            }
        }
    }

    default_locale()
}

fn default_settings_for_first_launch(paths: &AppPaths) -> AppSettings {
    let mut available = vec!["en-US".to_string(), "ru-RU".to_string()];
    let catalog = crate::localization::scan_locale_catalog(&paths.user_locales_dir());
    for entry in catalog.locales {
        if !available.iter().any(|t| t.eq_ignore_ascii_case(&entry.tag)) {
            available.push(entry.tag);
        }
    }

    AppSettings {
        locale: resolve_initial_locale(locops_platform::detect_os_locale().as_deref(), &available),
        ..AppSettings::default()
    }
}

fn default_theme_id() -> String {
    crate::theme::DEFAULT_THEME_ID.to_string()
}

fn default_density() -> String {
    "comfortable".to_string()
}

fn default_backup_retention_count() -> u32 {
    DEFAULT_BACKUP_RETENTION_COUNT
}

/// Notification channel preferences persisted inside `settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub desktop_alerts: bool,
    #[serde(default = "default_true")]
    pub gateway_events: bool,
    #[serde(default = "default_true")]
    pub project_events: bool,
    #[serde(default = "default_true")]
    pub certificate_expiry: bool,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            desktop_alerts: true,
            gateway_events: true,
            project_events: true,
            certificate_expiry: true,
        }
    }
}

/// Canonical versioned desktop application settings (`settings.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default = "default_theme_id")]
    pub theme_id: String,
    #[serde(default = "default_density")]
    pub density: String,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub caddy_binary_path: Option<String>,
    #[serde(default)]
    pub notifications: NotificationSettings,
    #[serde(default = "default_backup_retention_count")]
    pub backup_retention_count: u32,
    #[serde(default)]
    pub check_updates_on_startup: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            locale: default_locale(),
            theme_id: default_theme_id(),
            density: default_density(),
            minimize_to_tray: true,
            caddy_binary_path: None,
            notifications: NotificationSettings::default(),
            backup_retention_count: DEFAULT_BACKUP_RETENTION_COUNT,
            check_updates_on_startup: false,
        }
    }
}

/// Optional legacy `localStorage` preferences accepted once during initial migration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialLegacySettings {
    pub locale: Option<String>,
    pub theme_id: Option<String>,
    pub density: Option<String>,
    pub minimize_to_tray: Option<bool>,
    pub caddy_binary_path: Option<String>,
    pub notifications: Option<NotificationSettings>,
    pub backup_retention_count: Option<u32>,
    pub check_updates_on_startup: Option<bool>,
}

fn is_safe_id_token(val: &str, max_len: usize) -> bool {
    !val.is_empty()
        && val.len() <= max_len
        && val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub(crate) fn validate_caddy_binary_path(raw: &str) -> Result<(), AppError> {
    if raw.len() > 512 || raw.chars().any(char::is_control) {
        return Err(AppError::validation(
            "caddyBinaryPath exceeds 512 chars or contains control characters",
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::validation(
            "caddyBinaryPath must be an absolute path without '..' traversal",
        ));
    }
    let normalized = raw.replace('\\', "/").to_ascii_lowercase();
    if normalized.contains("/tmp/")
        || normalized.contains("/var/tmp/")
        || normalized.contains("/temp/")
        || normalized.contains("/appdata/local/temp/")
        || normalized.contains("/windows/temp/")
    {
        return Err(AppError::validation(
            "caddyBinaryPath cannot reside in a temporary directory",
        ));
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !file_name.eq_ignore_ascii_case("caddy") && !file_name.eq_ignore_ascii_case("caddy.exe") {
        return Err(AppError::validation(
            "caddyBinaryPath must point to a 'caddy' or 'caddy.exe' executable",
        ));
    }
    Ok(())
}

pub(crate) fn validate_settings(settings: &AppSettings) -> Result<(), AppError> {
    if settings.schema_version == 0 || settings.schema_version > SETTINGS_SCHEMA_VERSION {
        return Err(AppError::validation(format!(
            "Unsupported settings schemaVersion {} (supported: 1..={SETTINGS_SCHEMA_VERSION})",
            settings.schema_version
        )));
    }
    if !is_safe_id_token(&settings.locale, 32) {
        return Err(AppError::validation(
            "Settings locale must be 1..32 ASCII alphanumeric/'-'/'_' characters",
        ));
    }
    if !is_safe_id_token(&settings.theme_id, 64) {
        return Err(AppError::validation(
            "Settings themeId must be 1..64 ASCII alphanumeric/'-'/'_' characters",
        ));
    }
    if settings.density != "comfortable" && settings.density != "compact" {
        return Err(AppError::validation(
            "Settings density must be either 'comfortable' or 'compact'",
        ));
    }
    if !(MIN_BACKUP_RETENTION_COUNT..=MAX_BACKUP_RETENTION_COUNT)
        .contains(&settings.backup_retention_count)
    {
        return Err(AppError::validation(format!(
            "Settings backupRetentionCount must be between {MIN_BACKUP_RETENTION_COUNT} and {MAX_BACKUP_RETENTION_COUNT}"
        )));
    }
    if let Some(ref bin) = settings.caddy_binary_path {
        validate_caddy_binary_path(bin)?;
    }
    Ok(())
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "Refusing to overwrite symlink at '{}'",
                path.display()
            )));
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| AppError::io("Target file path missing parent directory"))?;
    fs::create_dir_all(parent).map_err(|e| {
        AppError::io(format!(
            "Failed to create directory '{}': {e}",
            parent.display()
        ))
    })?;

    let seq = SETTINGS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".settings.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| {
        AppError::io(format!(
            "Failed creating temporary settings file '{}': {e}",
            tmp_path.display()
        ))
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::io(format!(
            "Failed writing temporary settings file '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AppError::io(format!(
            "Failed atomically committing settings file '{}': {e}",
            path.display()
        ))
    })?;
    Ok(())
}

fn write_atomic_json(path: &Path, settings: &AppSettings) -> Result<(), AppError> {
    let json = serde_json::to_vec_pretty(settings)
        .map_err(|e| AppError::internal(format!("Failed serializing settings: {e}")))?;
    write_atomic_bytes(path, &json)
}

fn read_bounded_settings_bytes(path: &Path) -> Result<Vec<u8>, AppError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AppError::io(format!(
            "Failed inspecting settings file '{}': {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(
            "Settings file must be a regular non-symlink file",
        ));
    }
    if meta.len() > MAX_SETTINGS_FILE_BYTES as u64 {
        return Err(AppError::validation(format!(
            "Settings file '{}' exceeds maximum allowed size ({MAX_SETTINGS_FILE_BYTES} bytes)",
            path.display()
        )));
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts.open(path).map_err(|e| {
        AppError::io(format!(
            "Failed opening settings file '{}': {e}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_SETTINGS_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            AppError::io(format!(
                "Failed reading settings file '{}': {e}",
                path.display()
            ))
        })?;

    if bytes.len() > MAX_SETTINGS_FILE_BYTES {
        return Err(AppError::validation(format!(
            "Settings file '{}' exceeds maximum allowed size ({MAX_SETTINGS_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(bytes)
}

fn create_pre_migration_settings_backup(
    backup_dir: &Path,
    _orig_version: u32,
    raw_bytes: &[u8],
) -> Result<PathBuf, AppError> {
    let timestamp = Utc::now().format("%Y-%m-%d_%H-%M-%S-%3f");
    let seq = SETTINGS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup_path = backup_dir.join(format!("pre-migration-settings-{timestamp}-{seq}.json"));
    write_atomic_bytes(&backup_path, raw_bytes)?;
    Ok(backup_path)
}

/// Non-destructively migrates a parsed JSON value of `settings.json` through `v0 -> v1 -> v2`.
///
/// Rejects future schema versions (`schemaVersion > SETTINGS_SCHEMA_VERSION`) before any mutation.
/// Returns `(validated_settings, Some(original_version))` when up-migration occurred, or
/// `(validated_settings, None)` when already on `SETTINGS_SCHEMA_VERSION`.
pub fn migrate_settings_json_value(
    mut value: serde_json::Value,
) -> Result<(AppSettings, Option<u32>), AppError> {
    let obj = value
        .as_object_mut()
        .ok_or_else(|| AppError::validation("Settings JSON root must be an object"))?;

    let orig_version_u64 = match obj.get("schemaVersion") {
        None | Some(serde_json::Value::Null) => 0,
        Some(serde_json::Value::Number(n)) => n.as_u64().ok_or_else(|| {
            AppError::validation("Settings schemaVersion must be a non-negative integer")
        })?,
        Some(_) => {
            return Err(AppError::validation(
                "Settings schemaVersion must be an integer",
            ));
        }
    };

    if orig_version_u64 > u64::from(SETTINGS_SCHEMA_VERSION) {
        return Err(AppError::validation(format!(
            "Unsupported settings schemaVersion {orig_version_u64} (supported up to v{SETTINGS_SCHEMA_VERSION})"
        )));
    }

    let orig_version = orig_version_u64 as u32;
    let mut current_version = orig_version;

    // Step v0 (unversioned legacy) -> v1
    if current_version == 0 {
        if !obj.contains_key("themeId") {
            if let Some(legacy_theme) = obj.remove("theme") {
                obj.insert("themeId".to_string(), legacy_theme);
            }
        }
        if !obj.contains_key("minimizeToTray") {
            if let Some(legacy_min) = obj.remove("minimize_to_tray") {
                obj.insert("minimizeToTray".to_string(), legacy_min);
            }
        }
        if !obj.contains_key("caddyBinaryPath") {
            if let Some(legacy_caddy) = obj.remove("caddy_binary_path") {
                obj.insert("caddyBinaryPath".to_string(), legacy_caddy);
            }
        }
        obj.insert("schemaVersion".to_string(), serde_json::json!(1));
        current_version = 1;
    }

    // Step v1 -> v2 (introduce automatic backup retention count)
    if current_version == 1 {
        if !obj.contains_key("backupRetentionCount")
            || obj
                .get("backupRetentionCount")
                .is_some_and(serde_json::Value::is_null)
        {
            obj.insert(
                "backupRetentionCount".to_string(),
                serde_json::json!(DEFAULT_BACKUP_RETENTION_COUNT),
            );
        }
        obj.insert("schemaVersion".to_string(), serde_json::json!(2));
        current_version = 2;
    }

    debug_assert_eq!(current_version, SETTINGS_SCHEMA_VERSION);

    let parsed: AppSettings = serde_json::from_value(value)
        .map_err(|e| AppError::validation(format!("Malformed settings fields: {e}")))?;
    validate_settings(&parsed)?;

    let migrated_from = if orig_version < SETTINGS_SCHEMA_VERSION {
        Some(orig_version)
    } else {
        None
    };

    Ok((parsed, migrated_from))
}

fn settings_file_present(path: &Path) -> Result<bool, AppError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AppError::io(format!(
            "Failed inspecting settings path '{}': {e}",
            path.display()
        ))),
    }
}

/// Loads `settings.json` from `paths.settings_path()`, performing safe pre-migration backup
/// and up-migration when reading an older `v0`/`v1` schema file, or returning defaults if absent.
pub fn handle_settings_get(paths: &AppPaths) -> Result<AppSettings, AppError> {
    let settings_path = paths.settings_path();
    let _write_guard = SETTINGS_WRITE_LOCK
        .lock()
        .map_err(|e| AppError::internal(format!("Settings lock poisoned: {e}")))?;

    if !settings_file_present(&settings_path)? {
        return Ok(default_settings_for_first_launch(paths));
    }

    let raw_bytes = read_bounded_settings_bytes(&settings_path)?;
    let raw_value: serde_json::Value = serde_json::from_slice(&raw_bytes).map_err(|e| {
        AppError::validation(format!(
            "Malformed settings JSON in '{}': {e}",
            settings_path.display()
        ))
    })?;

    let (settings, migrated_from) = migrate_settings_json_value(raw_value)?;

    if let Some(orig_ver) = migrated_from {
        let backup_path =
            create_pre_migration_settings_backup(&paths.backups_dir(), orig_ver, &raw_bytes)?;
        if let Err(write_err) = write_atomic_json(&settings_path, &settings) {
            let _ = write_atomic_bytes(&settings_path, &raw_bytes);
            return Err(write_err);
        }
        let _ = prune_automatic_backups(
            &paths.backups_dir(),
            settings.backup_retention_count as usize,
        );
        tracing::info!(
            from_version = orig_ver,
            to_version = SETTINGS_SCHEMA_VERSION,
            backup = %backup_path.display(),
            "Up-migrated settings.json cleanly with pre-migration backup"
        );
    }

    Ok(settings)
}

/// Validates and atomically persists `settings.json`.
pub fn handle_settings_update(
    paths: &AppPaths,
    settings: AppSettings,
) -> Result<AppSettings, AppError> {
    let _write_guard = SETTINGS_WRITE_LOCK
        .lock()
        .map_err(|e| AppError::internal(format!("Settings write lock poisoned: {e}")))?;

    validate_settings(&settings)?;
    write_atomic_json(&paths.settings_path(), &settings)?;
    Ok(settings)
}

/// Non-destructively imports legacy `localStorage` preferences into `settings.json`
/// ONLY when `settings.json` does not yet exist on disk.
pub fn handle_settings_import_legacy(
    paths: &AppPaths,
    legacy: PartialLegacySettings,
) -> Result<AppSettings, AppError> {
    if settings_file_present(&paths.settings_path())? {
        return handle_settings_get(paths);
    }

    let mut settings = default_settings_for_first_launch(paths);
    if let Some(locale) = legacy.locale.filter(|s| !s.trim().is_empty()) {
        settings.locale = locale;
    }
    if let Some(theme_id) = legacy.theme_id.filter(|s| !s.trim().is_empty()) {
        settings.theme_id = theme_id;
    }
    if let Some(density) = legacy.density.filter(|s| !s.trim().is_empty()) {
        settings.density = density;
    }
    if let Some(minimize) = legacy.minimize_to_tray {
        settings.minimize_to_tray = minimize;
    }
    if let Some(bin) = legacy.caddy_binary_path.filter(|s| !s.trim().is_empty()) {
        settings.caddy_binary_path = Some(bin);
    }
    if let Some(notifs) = legacy.notifications {
        settings.notifications = notifs;
    }
    if let Some(retention) = legacy.backup_retention_count {
        settings.backup_retention_count = retention;
    }
    if let Some(check_updates) = legacy.check_updates_on_startup {
        settings.check_updates_on_startup = check_updates;
    }

    handle_settings_update(paths, settings)
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[tauri::command]
pub async fn settings_get(paths: State<'_, AppPaths>) -> Result<AppSettings, AppError> {
    let paths_clone = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_settings_get(&paths_clone))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining settings_get task: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn settings_update(
    settings: AppSettings,
    paths: State<'_, AppPaths>,
) -> Result<AppSettings, AppError> {
    let paths_clone = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_settings_update(&paths_clone, settings))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining settings_update task: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub fn settings_import_legacy(
    legacy: PartialLegacySettings,
    paths: State<'_, AppPaths>,
) -> Result<AppSettings, AppError> {
    handle_settings_import_legacy(&paths, legacy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn sample_paths(dir: &Path) -> AppPaths {
        AppPaths {
            data_dir: dir.join("data"),
            config_dir: dir.join("config"),
            log_dir: dir.join("logs"),
            cache_dir: dir.join("cache"),
            resource_dir: PathBuf::from("/bundle"),
        }
    }

    #[test]
    fn test_settings_defaults_save_and_schema_validation() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());

        let defaults = handle_settings_get(&paths).expect("defaults");
        assert_eq!(defaults.schema_version, SETTINGS_SCHEMA_VERSION);
        assert_eq!(defaults.theme_id, crate::theme::DEFAULT_THEME_ID);
        assert_eq!(
            defaults.backup_retention_count,
            DEFAULT_BACKUP_RETENTION_COUNT
        );

        let mut updated = defaults;
        updated.theme_id = "emerald-console".to_string();
        updated.density = "compact".to_string();
        updated.backup_retention_count = 10;
        #[cfg(target_os = "windows")]
        let valid_caddy_bin = "C:\\Program Files\\Caddy\\caddy.exe".to_string();
        #[cfg(not(target_os = "windows"))]
        let valid_caddy_bin = "/usr/local/bin/caddy".to_string();
        updated.caddy_binary_path = Some(valid_caddy_bin);
        handle_settings_update(&paths, updated.clone()).expect("save");

        let reloaded = handle_settings_get(&paths).expect("reload");
        assert_eq!(reloaded, updated);

        // Negative validation tests
        let mut bad_density = reloaded.clone();
        bad_density.density = "invalid-density".to_string();
        assert!(handle_settings_update(&paths, bad_density).is_err());

        let mut bad_ret_low = reloaded.clone();
        bad_ret_low.backup_retention_count = 1;
        assert!(handle_settings_update(&paths, bad_ret_low).is_err());

        let mut bad_ret_high = reloaded.clone();
        bad_ret_high.backup_retention_count = 500;
        assert!(handle_settings_update(&paths, bad_ret_high).is_err());

        let mut bad_caddy_rel = reloaded.clone();
        bad_caddy_rel.caddy_binary_path = Some("relative/caddy".to_string());
        assert!(handle_settings_update(&paths, bad_caddy_rel).is_err());

        let mut bad_caddy_exe = reloaded.clone();
        bad_caddy_exe.caddy_binary_path = Some("/usr/bin/bash".to_string());
        assert!(handle_settings_update(&paths, bad_caddy_exe).is_err());

        for temp_path in [
            "C:/Windows/Temp/caddy.exe",
            "C:/Users/alice/AppData/Local/Temp/caddy.exe",
            "/tmp/caddy",
        ] {
            let mut bad_caddy_tmp = reloaded.clone();
            bad_caddy_tmp.caddy_binary_path = Some(temp_path.to_string());
            assert!(
                handle_settings_update(&paths, bad_caddy_tmp).is_err(),
                "temp path {temp_path} must be rejected"
            );
        }

        let mut bad_locale = reloaded.clone();
        bad_locale.locale = "en/../../etc".to_string();
        assert!(handle_settings_update(&paths, bad_locale).is_err());

        // Zero and future schema versions must be rejected without modifying disk
        let mut zero_ver = reloaded.clone();
        zero_ver.schema_version = 0;
        assert!(handle_settings_update(&paths, zero_ver).is_err());

        let mut future = reloaded;
        future.schema_version = SETTINGS_SCHEMA_VERSION + 1;
        assert!(handle_settings_update(&paths, future).is_err());

        let future_raw = r#"{"schemaVersion":99,"locale":"en-US","themeId":"locops-graphite","density":"comfortable"}"#;
        fs::write(paths.settings_path(), future_raw).unwrap();
        assert!(handle_settings_get(&paths).is_err());
        assert_eq!(
            fs::read_to_string(paths.settings_path()).unwrap(),
            future_raw,
            "Downgrade guard must never mutate future-schema settings.json"
        );
        assert!(
            !paths.backups_dir().exists()
                || fs::read_dir(paths.backups_dir())
                    .map(|mut d| d.next().is_none())
                    .unwrap_or(true)
        );
    }

    #[test]
    fn test_settings_up_migration_v1_to_v2_with_backup() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        fs::create_dir_all(&paths.config_dir).unwrap();

        let v1_json = r#"{
  "schemaVersion": 1,
  "locale": "ru-RU",
  "themeId": "dracula",
  "density": "compact",
  "minimizeToTray": false,
  "caddyBinaryPath": null,
  "notifications": {
    "enabled": true,
    "desktopAlerts": false,
    "gatewayEvents": true,
    "projectEvents": false,
    "certificateExpiry": true
  }
}"#;
        fs::write(paths.settings_path(), v1_json).unwrap();

        let migrated = handle_settings_get(&paths).expect("v1 -> v2 up-migration");
        assert_eq!(migrated.schema_version, SETTINGS_SCHEMA_VERSION);
        assert_eq!(migrated.locale, "ru-RU");
        assert_eq!(migrated.theme_id, "dracula");
        assert_eq!(migrated.density, "compact");
        assert!(!migrated.minimize_to_tray);
        assert!(!migrated.notifications.desktop_alerts);
        assert!(!migrated.notifications.project_events);
        assert_eq!(
            migrated.backup_retention_count,
            DEFAULT_BACKUP_RETENTION_COUNT
        );

        // Verify disk file was rewritten cleanly to v2
        let on_disk = fs::read_to_string(paths.settings_path()).unwrap();
        assert!(on_disk.contains("\"schemaVersion\": 2"));
        assert!(on_disk.contains("\"backupRetentionCount\": 20"));

        // Verify pre-migration-settings-v1 backup preserves exact original v1 bytes
        let backups: Vec<_> = fs::read_dir(paths.backups_dir())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(backups.len(), 1);
        let bname = backups[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(bname.starts_with("pre-migration-settings-"));
        assert!(!bname.starts_with("pre-migration-settings-v"));
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), v1_json);
    }

    #[test]
    fn test_settings_up_migration_v0_unversioned_to_v2_and_size_bound() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        fs::create_dir_all(&paths.config_dir).unwrap();

        #[cfg(target_os = "windows")]
        let v0_caddy = r#"C:\\tools\\caddy.exe"#;
        #[cfg(not(target_os = "windows"))]
        let v0_caddy = "/usr/local/bin/caddy";
        #[cfg(target_os = "windows")]
        let expected_v0_caddy = r"C:\tools\caddy.exe";
        #[cfg(not(target_os = "windows"))]
        let expected_v0_caddy = "/usr/local/bin/caddy";

        let v0_legacy = format!(
            r#"{{
  "locale": "en-US",
  "theme": "nord",
  "density": "comfortable",
  "minimize_to_tray": false,
  "caddy_binary_path": "{v0_caddy}"
}}"#
        );
        fs::write(paths.settings_path(), &v0_legacy).unwrap();

        let migrated = handle_settings_get(&paths).expect("v0 -> v2 up-migration");
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.theme_id, "nord");
        assert!(!migrated.minimize_to_tray);
        assert_eq!(
            migrated.caddy_binary_path.as_deref(),
            Some(expected_v0_caddy)
        );
        assert_eq!(
            migrated.backup_retention_count,
            DEFAULT_BACKUP_RETENTION_COUNT
        );

        let bname = fs::read_dir(paths.backups_dir())
            .unwrap()
            .flatten()
            .next()
            .unwrap()
            .file_name()
            .to_string_lossy()
            .to_string();
        assert!(bname.starts_with("pre-migration-settings-"));
        assert!(!bname.starts_with("pre-migration-settings-v"));

        // Valid JSON exceeding 256 KiB size bound must be rejected BEFORE JSON parsing
        let huge_valid_json = format!(
            r#"{{"schemaVersion":2,"locale":"en-US","pad":"{}"}}"#,
            "a".repeat(MAX_SETTINGS_FILE_BYTES + 64)
        );
        fs::write(paths.settings_path(), huge_valid_json).unwrap();
        let size_err = handle_settings_get(&paths).expect_err("oversized settings.json must fail");
        assert!(
            size_err.message.contains("exceeds maximum allowed size"),
            "unexpected error for >256 KiB JSON: {}",
            size_err.message
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_settings_rejects_live_and_dangling_symlinks() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        fs::create_dir_all(&paths.config_dir).unwrap();

        let target = dir.path().join("outside-target.json");
        fs::write(
            &target,
            serde_json::to_vec(&AppSettings::default()).unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, paths.settings_path()).unwrap();
        assert!(handle_settings_get(&paths).is_err());
        assert!(handle_settings_update(&paths, AppSettings::default()).is_err());

        // Remove target to make settings.json a dangling symlink; must still fail closed (no default fallback)
        fs::remove_file(&target).unwrap();
        assert!(handle_settings_get(&paths).is_err());
        assert!(handle_settings_update(&paths, AppSettings::default()).is_err());
    }

    #[test]
    fn test_settings_legacy_import_is_non_destructive() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());

        let imported = handle_settings_import_legacy(
            &paths,
            PartialLegacySettings {
                locale: Some("ru-RU".to_string()),
                theme_id: Some("obsidian".to_string()),
                density: Some("compact".to_string()),
                minimize_to_tray: Some(false),
                caddy_binary_path: None,
                notifications: None,
                backup_retention_count: None,
                check_updates_on_startup: None,
            },
        )
        .expect("initial legacy import");

        assert_eq!(imported.schema_version, SETTINGS_SCHEMA_VERSION);
        assert_eq!(imported.locale, "ru-RU");
        assert_eq!(imported.theme_id, "obsidian");
        assert!(!imported.minimize_to_tray);

        // Second call when settings.json already exists MUST NOT overwrite persisted settings
        let second = handle_settings_import_legacy(
            &paths,
            PartialLegacySettings {
                locale: Some("en-US".to_string()),
                theme_id: Some("slate-night".to_string()),
                ..Default::default()
            },
        )
        .expect("non-destructive second call");
        assert_eq!(second, imported);
    }

    #[test]
    fn test_resolve_initial_locale_matches_exact_prefix_and_fallback() {
        let available = vec![
            "en-US".to_string(),
            "ru-RU".to_string(),
            "de-DE".to_string(),
        ];

        assert_eq!(resolve_initial_locale(Some("ru-RU"), &available), "ru-RU");
        assert_eq!(resolve_initial_locale(Some("ru_by"), &available), "ru-RU");
        assert_eq!(resolve_initial_locale(Some("ru"), &available), "ru-RU");
        assert_eq!(resolve_initial_locale(Some("en-GB"), &available), "en-US");
        assert_eq!(resolve_initial_locale(Some("de-AT"), &available), "de-DE");
        assert_eq!(resolve_initial_locale(Some("ja-JP"), &available), "en-US");
        assert_eq!(resolve_initial_locale(Some(""), &available), "en-US");
        assert_eq!(resolve_initial_locale(None, &available), "en-US");
    }
}
