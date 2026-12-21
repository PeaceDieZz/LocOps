//! Signed in-app application update orchestration (LOC-0082).
//!
//! All update discovery, Ed25519/minisign verification, pre-update WAL snapshots,
//! and pre-exit security cleanup execute strictly inside Rust. The WebView remains
//! unprivileged behind narrow typed Tauri IPC commands.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(not(test))]
use chrono::Utc;
use locops_core::domain::app_error::AppError;
#[cfg(not(test))]
use locops_core::domain::app_error::{ErrorCategory, ErrorCode};
use locops_core::domain::backup::DEFAULT_BACKUP_RETENTION_COUNT;
use locops_core::domain::updater::{
    sanitize_endpoint_display, validate_updater_endpoint_url, validate_updater_pubkey,
    AvailableUpdateInfo, DistributionMode, UpdaterStateKind, UpdaterStatusInfo,
};
use locops_storage::prune_automatic_backups;
#[cfg(not(test))]
use tauri::{AppHandle, Emitter, Manager, State};
#[cfg(not(test))]
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::paths::AppPaths;
use crate::settings::handle_settings_get;
use crate::storage_state::ManagedStorage;

/// Marker file placed in Portable packages (`.zip` / `.tar.gz`) to reliably suppress
/// in-place updates even when the Windows binary was patched for NSIS bundling.
pub const PORTABLE_MARKER_FILENAME: &str = "locops.portable";

/// Event emitted to the WebView while downloading a verified update package.
#[cfg(not(test))]
const UPDATER_PROGRESS_EVENT: &str = "updater://progress";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterRuntimeConfig {
    pub endpoints: Vec<String>,
    pub pubkey: Option<String>,
    pub allow_http_loopback: bool,
}

impl UpdaterRuntimeConfig {
    /// Resolves and validates updater endpoint/pubkey configuration.
    ///
    /// Environment variable overrides (`LOCOPS_UPDATER_ENDPOINT`, `LOCOPS_UPDATER_PUBKEY`)
    /// are honored strictly in debug builds (`allow_debug_overrides = true`) so production
    /// binaries remain pinned to their signed release configuration.
    #[must_use]
    pub fn resolve_from_raw(
        config_endpoints: Vec<String>,
        config_pubkey: Option<String>,
        env_endpoint: Option<String>,
        env_pubkey: Option<String>,
        allow_debug_overrides: bool,
    ) -> Self {
        let raw_endpoints = if allow_debug_overrides {
            match env_endpoint.map(|s| s.trim().to_string()) {
                Some(ep) if !ep.is_empty() => vec![ep],
                _ => config_endpoints,
            }
        } else {
            config_endpoints
        };

        let raw_pubkey = if allow_debug_overrides {
            match env_pubkey.map(|s| s.trim().to_string()) {
                Some(pk) if !pk.is_empty() => Some(pk),
                _ => config_pubkey,
            }
        } else {
            config_pubkey
        };

        let endpoints = raw_endpoints
            .into_iter()
            .filter_map(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return None;
                }
                match validate_updater_endpoint_url(trimmed, allow_debug_overrides) {
                    Ok(valid) => Some(valid),
                    Err(err) => {
                        tracing::warn!(error = %err.message, "Ignoring invalid updater endpoint URL");
                        None
                    }
                }
            })
            .collect();

        let pubkey = raw_pubkey.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            match validate_updater_pubkey(trimmed) {
                Ok(()) => Some(trimmed.to_string()),
                Err(err) => {
                    tracing::warn!(error = %err.message, "Ignoring invalid updater public key");
                    None
                }
            }
        });

        Self {
            endpoints,
            pubkey,
            allow_http_loopback: allow_debug_overrides,
        }
    }

    #[cfg(not(test))]
    #[must_use]
    pub fn from_app(app: &AppHandle) -> Self {
        let mut config_endpoints = Vec::new();
        let mut config_pubkey = None;

        if let Some(updater_cfg) = app.config().plugins.0.get("updater") {
            if let Some(arr) = updater_cfg.get("endpoints").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        config_endpoints.push(s.to_string());
                    }
                }
            }
            if let Some(pk) = updater_cfg.get("pubkey").and_then(|v| v.as_str()) {
                if !pk.trim().is_empty() {
                    config_pubkey = Some(pk.trim().to_string());
                }
            }
        }

        let allow_debug = cfg!(debug_assertions);
        let env_endpoint = if allow_debug {
            std::env::var("LOCOPS_UPDATER_ENDPOINT").ok()
        } else {
            None
        };
        let env_pubkey = if allow_debug {
            std::env::var("LOCOPS_UPDATER_PUBKEY").ok()
        } else {
            None
        };

        Self::resolve_from_raw(
            config_endpoints,
            config_pubkey,
            env_endpoint,
            env_pubkey,
            allow_debug,
        )
    }

    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.endpoints.is_empty() && self.pubkey.is_some()
    }

    #[must_use]
    pub fn endpoint_display(&self) -> Option<String> {
        self.endpoints
            .first()
            .and_then(|url| sanitize_endpoint_display(url))
    }
}

/// Normalized runtime bundle classification decoupled from private `tauri_utils::BundleType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeBundleKind {
    Nsis,
    Deb,
    AppImage,
    Other,
    None,
}

/// Determines the runtime distribution mechanism from marker files, installer metadata,
/// and bundle type so Portable/Dev packages can never invoke in-place self-updates.
#[must_use]
pub fn detect_distribution_mode_with_flags(
    exe_dir: Option<&Path>,
    bundle_kind: RuntimeBundleKind,
    is_debug: bool,
    has_windows_uninstaller: bool,
) -> DistributionMode {
    if let Some(dir) = exe_dir {
        if dir.join(PORTABLE_MARKER_FILENAME).is_file() {
            return DistributionMode::Portable;
        }
    }

    if is_debug && bundle_kind == RuntimeBundleKind::None {
        return DistributionMode::DevBuild;
    }

    match bundle_kind {
        RuntimeBundleKind::Nsis => {
            if has_windows_uninstaller {
                DistributionMode::InstalledNsis
            } else {
                DistributionMode::Portable
            }
        }
        RuntimeBundleKind::Deb => DistributionMode::InstalledDeb,
        RuntimeBundleKind::AppImage => DistributionMode::InstalledAppImage,
        RuntimeBundleKind::None => {
            if is_debug {
                DistributionMode::DevBuild
            } else if has_windows_uninstaller {
                DistributionMode::InstalledCustom
            } else {
                DistributionMode::Portable
            }
        }
        RuntimeBundleKind::Other => DistributionMode::Unknown,
    }
}

#[cfg(not(test))]
#[must_use]
fn current_bundle_kind() -> RuntimeBundleKind {
    match tauri::utils::platform::bundle_type() {
        Some(bundle) => match format!("{bundle:?}").as_str() {
            "Nsis" => RuntimeBundleKind::Nsis,
            "Deb" => RuntimeBundleKind::Deb,
            "AppImage" => RuntimeBundleKind::AppImage,
            _ => RuntimeBundleKind::Other,
        },
        None => RuntimeBundleKind::None,
    }
}

#[cfg(not(test))]
#[must_use]
fn detect_runtime_distribution_mode() -> DistributionMode {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let bundle_kind = current_bundle_kind();
    #[cfg(windows)]
    let has_uninstaller = exe_dir
        .as_ref()
        .is_some_and(|dir| dir.join("uninstall.exe").is_file());
    #[cfg(not(windows))]
    let has_uninstaller = false;

    detect_distribution_mode_with_flags(
        exe_dir.as_deref(),
        bundle_kind,
        cfg!(debug_assertions),
        has_uninstaller,
    )
}

/// Shared updater state managed in Tauri (`AppHandle::manage`).
pub struct ManagedUpdaterState {
    pub config: UpdaterRuntimeConfig,
    pub distribution_mode: DistributionMode,
    pub current_version: String,
    #[cfg(not(test))]
    pending_update: Mutex<Option<Update>>,
    pending_info: Mutex<Option<AvailableUpdateInfo>>,
    last_checked_at: Mutex<Option<String>>,
}

impl ManagedUpdaterState {
    #[cfg(not(test))]
    #[must_use]
    pub fn from_app(app: &AppHandle) -> Self {
        Self {
            config: UpdaterRuntimeConfig::from_app(app),
            distribution_mode: detect_runtime_distribution_mode(),
            current_version: app.package_info().version.to_string(),
            #[cfg(not(test))]
            pending_update: Mutex::new(None),
            pending_info: Mutex::new(None),
            last_checked_at: Mutex::new(None),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn for_test(
        config: UpdaterRuntimeConfig,
        distribution_mode: DistributionMode,
        current_version: String,
    ) -> Self {
        Self {
            config,
            distribution_mode,
            current_version,
            pending_info: Mutex::new(None),
            last_checked_at: Mutex::new(None),
        }
    }

    /// Computes a consistent [`UpdaterStatusInfo`] snapshot combining runtime state
    /// and persisted `settings.json` update preferences.
    pub fn status_snapshot(&self, paths: &AppPaths) -> Result<UpdaterStatusInfo, AppError> {
        let check_on_startup = handle_settings_get(paths)
            .map(|s| s.check_updates_on_startup)
            .unwrap_or(false);
        let pending_update = self
            .pending_info
            .lock()
            .map_err(|e| AppError::internal(format!("Updater pending_info lock poisoned: {e}")))?
            .clone();
        let last_checked_at = self
            .last_checked_at
            .lock()
            .map_err(|e| AppError::internal(format!("Updater last_checked lock poisoned: {e}")))?
            .clone();

        let configured = self.config.is_configured();
        let in_place_supported = self.distribution_mode.supports_in_place_update();

        let state = if !configured {
            UpdaterStateKind::NotConfigured
        } else if pending_update.is_some() {
            UpdaterStateKind::UpdateAvailable
        } else if !in_place_supported {
            UpdaterStateKind::UnsupportedDistribution
        } else if last_checked_at.is_some() {
            UpdaterStateKind::UpToDate
        } else {
            UpdaterStateKind::Idle
        };

        Ok(UpdaterStatusInfo {
            current_version: self.current_version.clone(),
            distribution_mode: self.distribution_mode,
            in_place_supported,
            configured,
            endpoint_display: self.config.endpoint_display(),
            check_on_startup,
            last_checked_at,
            state,
            pending_update,
        })
    }
}

/// Captures a WAL-checkpointed `pre-update` SQLite backup and prunes old snapshots
/// before launching any installer binary (`ADR-0011`).
pub fn prepare_for_update_install(
    paths: &AppPaths,
    storage: &ManagedStorage,
) -> Result<Option<PathBuf>, AppError> {
    let retention = handle_settings_get(paths)
        .map(|s| s.backup_retention_count as usize)
        .unwrap_or(DEFAULT_BACKUP_RETENTION_COUNT as usize);

    let db = storage.require_ready()?;
    let backup_dir = paths.backups_dir();
    let backup_path = db
        .create_named_backup(&backup_dir, "pre-update")
        .map_err(|e| AppError::database(format!("Failed creating pre-update backup: {e}")))?;

    let _ = prune_automatic_backups(&backup_dir, retention);

    tracing::info!(
        backup = ?backup_path.as_ref().map(|p| p.display().to_string()),
        "Created WAL-safe pre-update database backup"
    );
    Ok(backup_path)
}

/// Ensures ephemeral TLS `.key` files are zero-scrubbed before application exit or update restart.
pub fn scrub_ephemeral_secrets_before_update(paths: &AppPaths) {
    crate::certificates::cleanup_runtime_tls_dir(paths);
}

#[cfg(not(test))]
fn run_pre_exit_cleanup(app: &AppHandle) {
    use tauri_plugin_window_state::AppHandleExt;

    let paths = app.state::<AppPaths>();
    scrub_ephemeral_secrets_before_update(&paths);
    crate::tray::destroy_tray_menu_window(app);
    #[cfg(target_os = "windows")]
    locops_platform::windows::shutdown_elevated_session_broker();
    let _ = app.save_window_state(crate::window_state_flags());
    app.cleanup_before_exit();
}

#[cfg(not(test))]
fn map_updater_plugin_error(err: tauri_plugin_updater::Error) -> AppError {
    use tauri_plugin_updater::Error as UpdaterErr;

    match &err {
        UpdaterErr::InsecureTransportProtocol => AppError::validation(
            "Updater endpoint rejected: HTTPS is required in production builds",
        ),
        UpdaterErr::Minisign(_)
        | UpdaterErr::Base64(_)
        | UpdaterErr::SignatureUtf8(_)
        | UpdaterErr::SignedVersionMismatch { .. } => AppError::new(
            ErrorCode::PermissionDenied,
            ErrorCategory::Platform,
            format!("Update cryptographic signature verification failed: {err}"),
        ),
        UpdaterErr::Network(_)
        | UpdaterErr::Reqwest(_)
        | UpdaterErr::Serialization(_)
        | UpdaterErr::ReleaseNotFound
        | UpdaterErr::TargetNotFound(_)
        | UpdaterErr::TargetsNotFound(_) => AppError::new(
            ErrorCode::PlatformError,
            ErrorCategory::Platform,
            format!("Update server request failed: {err}"),
        ),
        UpdaterErr::Io(_)
        | UpdaterErr::PackageInstallFailed
        | UpdaterErr::DebInstallFailed
        | UpdaterErr::AuthenticationFailed => {
            AppError::platform(format!("Update package installation failed: {err}"))
        }
        _ => AppError::platform(format!("Updater error: {err}")),
    }
}

#[cfg(not(test))]
#[tauri::command]
pub fn updater_get_status(
    state: State<'_, ManagedUpdaterState>,
    paths: State<'_, AppPaths>,
) -> Result<UpdaterStatusInfo, AppError> {
    state.status_snapshot(&paths)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn updater_check(
    app: AppHandle,
    state: State<'_, ManagedUpdaterState>,
    paths: State<'_, AppPaths>,
) -> Result<UpdaterStatusInfo, AppError> {
    if !state.config.is_configured() || !state.distribution_mode.supports_in_place_update() {
        return state.status_snapshot(&paths);
    }

    let pubkey = state
        .config
        .pubkey
        .clone()
        .ok_or_else(|| AppError::validation("Updater public key is not configured"))?;

    let mut urls = Vec::with_capacity(state.config.endpoints.len());
    for raw in &state.config.endpoints {
        let parsed = tauri::Url::parse(raw)
            .map_err(|e| AppError::validation(format!("Invalid updater URL '{raw}': {e}")))?;
        // Defense-in-depth: re-verify WHATWG-normalized URL before issuing network requests
        validate_updater_endpoint_url(parsed.as_str(), state.config.allow_http_loopback)?;
        urls.push(parsed);
    }

    let cleanup_handle = app.clone();
    let updater = app
        .updater_builder()
        .pubkey(pubkey)
        .endpoints(urls)
        .map_err(map_updater_plugin_error)?
        .timeout(std::time::Duration::from_secs(30))
        .on_before_exit(move || {
            run_pre_exit_cleanup(&cleanup_handle);
        })
        .build()
        .map_err(map_updater_plugin_error)?;

    let found_update = updater.check().await.map_err(map_updater_plugin_error)?;
    let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut last_guard = state
            .last_checked_at
            .lock()
            .map_err(|e| AppError::internal(format!("Updater last_checked lock poisoned: {e}")))?;
        *last_guard = Some(now_iso);
    }

    if let Some(update) = found_update {
        let info = AvailableUpdateInfo {
            version: update.version.clone(),
            current_version: update.current_version.clone(),
            pub_date: update.date.map(|d| d.to_string()),
            notes: update.body.clone(),
            target: update.target.clone(),
        };
        {
            let mut info_guard = state.pending_info.lock().map_err(|e| {
                AppError::internal(format!("Updater pending_info lock poisoned: {e}"))
            })?;
            *info_guard = Some(info);
        }
        {
            let mut upd_guard = state.pending_update.lock().map_err(|e| {
                AppError::internal(format!("Updater pending_update lock poisoned: {e}"))
            })?;
            *upd_guard = Some(update);
        }
    } else {
        {
            let mut info_guard = state.pending_info.lock().map_err(|e| {
                AppError::internal(format!("Updater pending_info lock poisoned: {e}"))
            })?;
            *info_guard = None;
        }
        {
            let mut upd_guard = state.pending_update.lock().map_err(|e| {
                AppError::internal(format!("Updater pending_update lock poisoned: {e}"))
            })?;
            *upd_guard = None;
        }
    }

    state.status_snapshot(&paths)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn updater_install(
    app: AppHandle,
    state: State<'_, ManagedUpdaterState>,
    paths: State<'_, AppPaths>,
    storage: State<'_, ManagedStorage>,
) -> Result<(), AppError> {
    if !state.distribution_mode.supports_in_place_update() {
        return Err(AppError::validation(format!(
            "In-place signed updates are disabled for {:?} distribution; please update manually",
            state.distribution_mode
        )));
    }

    let update = {
        let mut upd_guard = state.pending_update.lock().map_err(|e| {
            AppError::internal(format!("Updater pending_update lock poisoned: {e}"))
        })?;
        upd_guard
            .take()
            .ok_or_else(|| AppError::not_found("No verified update is currently staged"))?
    };

    let paths_clone = paths.inner().clone();
    let storage_clone = storage.inner().clone();
    let backup_res = tauri::async_runtime::spawn_blocking(move || {
        prepare_for_update_install(&paths_clone, &storage_clone)
    })
    .await
    .map_err(|e| AppError::internal(format!("pre-update backup join error: {e}")))?;

    if let Err(err) = backup_res {
        // Restore pending Update so the user can retry after fixing storage issues
        if let Ok(mut upd_guard) = state.pending_update.lock() {
            *upd_guard = Some(update);
        }
        return Err(err);
    }

    let app_for_progress = app.clone();
    let app_for_finish = app.clone();
    let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let downloaded_total = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let started_cb = started.clone();
    let downloaded_cb = downloaded_total.clone();
    let finish_total = downloaded_total.clone();

    let install_result = update
        .download_and_install(
            move |chunk_len, content_len| {
                if !started_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    let _ = app_for_progress.emit(
                        UPDATER_PROGRESS_EVENT,
                        locops_core::domain::updater::UpdateDownloadProgress {
                            event: "started".to_string(),
                            downloaded_bytes: 0,
                            total_bytes: content_len,
                        },
                    );
                }
                let so_far = downloaded_cb
                    .fetch_add(chunk_len as u64, std::sync::atomic::Ordering::SeqCst)
                    + chunk_len as u64;
                let _ = app_for_progress.emit(
                    UPDATER_PROGRESS_EVENT,
                    locops_core::domain::updater::UpdateDownloadProgress {
                        event: "progress".to_string(),
                        downloaded_bytes: so_far,
                        total_bytes: content_len,
                    },
                );
            },
            move || {
                let final_bytes = finish_total.load(std::sync::atomic::Ordering::SeqCst);
                let _ = app_for_finish.emit(
                    UPDATER_PROGRESS_EVENT,
                    locops_core::domain::updater::UpdateDownloadProgress {
                        event: "finished".to_string(),
                        downloaded_bytes: final_bytes,
                        total_bytes: Some(final_bytes),
                    },
                );
            },
        )
        .await;

    if let Err(err) = install_result {
        if let Ok(mut upd_guard) = state.pending_update.lock() {
            *upd_guard = Some(update);
        }
        return Err(map_updater_plugin_error(err));
    }

    if let Ok(mut info_guard) = state.pending_info.lock() {
        *info_guard = None;
    }

    #[cfg(not(target_os = "windows"))]
    {
        run_pre_exit_cleanup(&app);
        app.restart();
    }

    #[cfg(target_os = "windows")]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::models::Project;
    use locops_core::ports::ProjectRepositoryPort;
    use locops_storage::SqliteStorage;
    use minisign_verify::{PublicKey, Signature};
    use tempfile::tempdir;

    const MINISIGN_TEST_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const MINISIGN_TEST_SIG: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";

    const TAURI_WRAPPED_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEUwNDRGMjkwRjg2MDhCRDAKUldUUWkyRDRrUEpFNEQ4SmdwcU5PaXl6R2ZRUUNvUnhIaVkwVUltV0NMaEx6VTkrWVhpT0ZqeEEK";

    fn sample_paths(base: &Path) -> AppPaths {
        AppPaths {
            data_dir: base.join("data"),
            config_dir: base.join("config"),
            log_dir: base.join("logs"),
            cache_dir: base.join("cache"),
            resource_dir: base.join("resources"),
        }
    }

    #[test]
    fn distribution_mode_guards_portable_even_when_nsis_patched() {
        let dir = tempdir().expect("tempdir");

        // Standard NSIS install with uninstall.exe alongside exe
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(dir.path()),
                RuntimeBundleKind::Nsis,
                false,
                true
            ),
            DistributionMode::InstalledNsis
        );

        // Missing uninstall.exe defaults safely to Portable
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(dir.path()),
                RuntimeBundleKind::Nsis,
                false,
                false
            ),
            DistributionMode::Portable
        );

        // Explicit locops.portable marker overrides even Nsis + uninstall.exe
        std::fs::write(dir.path().join(PORTABLE_MARKER_FILENAME), b"portable").unwrap();
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(dir.path()),
                RuntimeBundleKind::Nsis,
                false,
                true
            ),
            DistributionMode::Portable
        );

        // Release --no-bundle Windows executable with sibling uninstall.exe classifies as InstalledCustom
        let clean_dir = tempdir().expect("clean_dir");
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_dir.path()),
                RuntimeBundleKind::None,
                false,
                true
            ),
            DistributionMode::InstalledCustom
        );

        // Release --no-bundle executable without uninstall.exe defaults safely to Portable
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_dir.path()),
                RuntimeBundleKind::None,
                false,
                false
            ),
            DistributionMode::Portable
        );

        // Explicit locops.portable marker overrides even InstalledCustom with uninstall.exe
        std::fs::write(clean_dir.path().join(PORTABLE_MARKER_FILENAME), b"portable").unwrap();
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_dir.path()),
                RuntimeBundleKind::None,
                false,
                true
            ),
            DistributionMode::Portable
        );

        // Linux Deb / AppImage and DevBuild
        let clean_linux_dir = tempdir().expect("clean_linux_dir");
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_linux_dir.path()),
                RuntimeBundleKind::Deb,
                false,
                false
            ),
            DistributionMode::InstalledDeb
        );
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_linux_dir.path()),
                RuntimeBundleKind::AppImage,
                false,
                false
            ),
            DistributionMode::InstalledAppImage
        );
        assert_eq!(
            detect_distribution_mode_with_flags(
                Some(clean_linux_dir.path()),
                RuntimeBundleKind::None,
                true,
                false
            ),
            DistributionMode::DevBuild
        );
    }

    #[test]
    fn runtime_config_blocks_env_override_and_insecure_http_in_prod() {
        let prod_cfg = UpdaterRuntimeConfig::resolve_from_raw(
            vec!["http://127.0.0.1:3007/latest.json".to_string()],
            Some(TAURI_WRAPPED_PUBKEY.to_string()),
            Some("https://evil.example/latest.json".to_string()),
            Some(TAURI_WRAPPED_PUBKEY.to_string()),
            false,
        );
        assert!(prod_cfg.endpoints.is_empty());
        assert!(!prod_cfg.is_configured());

        // Debug mode honors validated loopback overrides
        let dbg_cfg = UpdaterRuntimeConfig::resolve_from_raw(
            vec![],
            None,
            Some("http://127.0.0.1:3007/latest.json?token=abc".to_string()),
            Some(TAURI_WRAPPED_PUBKEY.to_string()),
            true,
        );
        assert!(dbg_cfg.is_configured());
        assert_eq!(
            dbg_cfg.endpoint_display(),
            Some("http://127.0.0.1:3007".to_string())
        );
    }

    #[test]
    fn status_snapshot_reports_not_configured_without_endpoint_or_key() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();

        let state = ManagedUpdaterState::for_test(
            UpdaterRuntimeConfig {
                endpoints: vec![],
                pubkey: None,
                allow_http_loopback: false,
            },
            DistributionMode::InstalledNsis,
            "0.8.3".to_string(),
        );
        let snap = state.status_snapshot(&paths).expect("status snapshot");
        assert!(!snap.configured);
        assert_eq!(snap.state, UpdaterStateKind::NotConfigured);
        assert!(snap.in_place_supported);
        assert!(!snap.check_on_startup);
    }

    #[test]
    fn minisign_signature_verification_rejects_tampered_payload_and_wrong_key() {
        let pk = PublicKey::from_base64(MINISIGN_TEST_PUBKEY).expect("valid pubkey");
        let sig = Signature::decode(MINISIGN_TEST_SIG).expect("valid signature");

        // 1. Valid payload succeeds
        assert!(pk.verify(&b"test"[..], &sig, false).is_ok());

        // 2. Single-byte tampered payload must fail
        assert!(pk.verify(&b"tesT"[..], &sig, false).is_err());

        // 3. Different Ed25519 public key must fail
        let other_pk =
            PublicKey::from_base64("RWTQi2D4kPJE4D8JgpqNOiyzGfQQCoRxHiY0UImWCLhLzU9+YXiOFjxA")
                .expect("other valid pubkey");
        assert!(other_pk.verify(&b"test"[..], &sig, false).is_err());
    }

    #[test]
    fn pre_update_backup_and_cleanup_preserve_all_user_data_and_scrub_keys() {
        let dir = tempdir().expect("tempdir");
        let paths = sample_paths(dir.path());
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::create_dir_all(paths.user_themes_dir()).unwrap();
        std::fs::create_dir_all(paths.user_locales_dir()).unwrap();
        std::fs::create_dir_all(paths.runtime_tls_dir()).unwrap();

        let storage =
            SqliteStorage::open(paths.database_path(), paths.backups_dir()).expect("open db");
        let project = Project::new("AppDataPreserve", None, 10).expect("project");
        storage
            .project_repository()
            .save_project(&project)
            .expect("save project");
        let managed_storage = ManagedStorage::from_open_result(Ok(storage), paths.database_path());

        let theme_file = paths.user_themes_dir().join("custom.json");
        let locale_file = paths.user_locales_dir().join("fr-FR.json");
        std::fs::write(&theme_file, b"{\"id\":\"custom\"}").unwrap();
        std::fs::write(&locale_file, b"{\"tag\":\"fr-FR\"}").unwrap();

        let ephemeral_key = paths.runtime_tls_dir().join("ephemeral.key");
        std::fs::write(&ephemeral_key, b"-----BEGIN PRIVATE KEY-----\nSECRET\n").unwrap();

        let backup_path =
            prepare_for_update_install(&paths, &managed_storage).expect("pre-update backup");
        let backup_file = backup_path.expect("expected pre-update backup file");
        assert!(backup_file.is_file());
        assert!(backup_file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pre-update-") && n.ends_with(".db")));

        scrub_ephemeral_secrets_before_update(&paths);
        assert!(
            !ephemeral_key.exists(),
            "runtime-tls key must be scrubbed before exit"
        );

        // User SQLite DB, custom themes, and external locales must stay completely intact
        assert!(paths.database_path().is_file());
        assert_eq!(
            std::fs::read_to_string(&theme_file).unwrap(),
            "{\"id\":\"custom\"}"
        );
        assert_eq!(
            std::fs::read_to_string(&locale_file).unwrap(),
            "{\"tag\":\"fr-FR\"}"
        );
    }
}
