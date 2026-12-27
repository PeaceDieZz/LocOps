//! LocOps Desktop application entry point and IPC handlers.

pub mod backup;
pub mod certificates;
pub mod diagnostics;
pub mod docker;
pub mod domains;
pub mod firewall;
pub mod gateway;
pub mod localization;
pub mod logging;
pub mod paths;
pub mod platform;
pub mod routes;
pub mod settings;
pub mod storage_state;
pub mod theme;
pub mod tray;
pub mod updater;

use localization::{
    generate_locale_template, read_locale_pack, scan_locale_catalog, LocaleCatalog, LocalePack,
};
use locops_core::domain::app_error::AppError;
use locops_core::domain::models::{Project, ProjectId};
use locops_core::ports::ProjectRepositoryPort;
use locops_storage::SqliteStorage;
#[cfg(not(test))]
use logging::{get_log_info, read_recent_logs, LogInfo};
#[cfg(not(test))]
use paths::AppPaths;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Storage metadata information returned to UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageInfo {
    pub db_path: String,
    pub schema_version: usize,
    pub projects_count: usize,
    pub routes_count: usize,
}

#[cfg(not(test))]
#[derive(Debug, Clone)]
pub struct ActiveDesktopNotificationState {
    pub aumid: String,
    #[cfg(target_os = "windows")]
    pub icon_ico_path: Option<std::path::PathBuf>,
}

#[cfg(not(test))]
#[tauri::command]
async fn notification_send_desktop(
    app: tauri::AppHandle,
    state: tauri::State<'_, ActiveDesktopNotificationState>,
    title: String,
    body: Option<String>,
) -> Result<String, AppError> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        return Err(AppError::validation(
            "Desktop notification title cannot be empty",
        ));
    }
    let clean_body = body.unwrap_or_default().trim().to_string();

    #[cfg(target_os = "windows")]
    {
        let _ = app;
        let aumid = state.aumid.clone();
        let icon_ico = state.icon_ico_path.clone();
        tauri::async_runtime::spawn_blocking(move || {
            use tauri_winrt_notification::{Sound, Toast};

            let mut toast = Toast::new(&aumid)
                .title(&clean_title)
                .sound(Some(Sound::Default));
            if !clean_body.is_empty() {
                toast = toast.text1(&clean_body);
            }

            match toast.show() {
                Ok(()) => Ok("winrt".to_string()),
                Err(winrt_err) => {
                    tracing::warn!(
                        aumid = %aumid,
                        error = %winrt_err,
                        "WinRT toast notification failed; falling back to Win32 balloon"
                    );
                    locops_platform::windows::notifications::send_windows_balloon_fallback(
                        &clean_title,
                        &clean_body,
                        icon_ico.as_deref(),
                    )
                    .map(|()| "balloon".to_string())
                    .map_err(|balloon_err| {
                        AppError::platform(format!(
                            "Windows notification failed (WinRT: {winrt_err}; Balloon: {balloon_err})"
                        ))
                    })
                }
            }
        })
        .await
        .map_err(|e| AppError::internal(format!("notification task join error: {e}")))?
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        use tauri_plugin_notification::NotificationExt;
        let mut builder = app.notification().builder().title(&clean_title);
        if !clean_body.is_empty() {
            builder = builder.body(&clean_body);
        }
        builder
            .show()
            .map(|()| "plugin".to_string())
            .map_err(|e| AppError::platform(format!("Desktop notification failed: {e}")))
    }
}

/// Returns the current LocOps application version.
#[must_use]
pub fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(not(test))]
#[tauri::command]
#[must_use]
fn get_app_version() -> &'static str {
    app_version()
}

#[cfg(not(test))]
#[tauri::command]
#[must_use]
fn app_get_paths(paths: tauri::State<'_, paths::AppPaths>) -> paths::AppPathsInfo {
    paths::AppPathsInfo::from_paths(paths.inner())
}

pub(crate) fn handle_get_stats(storage: &SqliteStorage) -> Result<StorageInfo, AppError> {
    let stats = storage.stats()?;
    Ok(StorageInfo {
        db_path: storage.database_path().unwrap_or(":memory:").to_string(),
        schema_version: stats.schema_version,
        projects_count: stats.projects_count,
        routes_count: stats.routes_count,
    })
}

pub(crate) fn handle_list_projects(storage: &SqliteStorage) -> Result<Vec<Project>, AppError> {
    let repo = storage.project_repository();
    repo.list_projects().map_err(Into::into)
}

pub(crate) fn handle_create_project(
    storage: &SqliteStorage,
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
) -> Result<Project, AppError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let project = Project::new_with_appearance(
        &name,
        root_path,
        icon.as_deref(),
        icon_color.as_deref(),
        now,
    )?;
    let repo = storage.project_repository();
    repo.save_project(&project)?;
    tracing::info!(
        project_id = %project.id,
        project_name = %project.name,
        project_icon = %project.icon,
        project_icon_color = %project.icon_color,
        "Created new project"
    );
    Ok(project)
}

pub(crate) fn handle_update_project(
    storage: &SqliteStorage,
    id: &str,
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
) -> Result<Project, AppError> {
    let project_id = ProjectId::parse(id)?;
    let repo = std::sync::Arc::new(storage.project_repository());
    let service = locops_core::application::ProjectService::new(repo);
    let updated = service.update_project(
        &project_id,
        &name,
        root_path,
        icon.as_deref(),
        icon_color.as_deref(),
    )?;
    tracing::info!(
        project_id = %updated.id,
        project_name = %updated.name,
        project_icon = %updated.icon,
        project_icon_color = %updated.icon_color,
        "Updated project"
    );
    Ok(updated)
}

pub(crate) fn handle_delete_project(storage: &SqliteStorage, id: &str) -> Result<bool, AppError> {
    let project_id = ProjectId::parse(id)?;
    let repo = storage.project_repository();
    let deleted = repo.delete_project(&project_id)?;
    tracing::info!(project_id = %id, deleted = %deleted, "Deleted project");
    Ok(deleted)
}

pub(crate) fn handle_reorder_projects(
    storage: &SqliteStorage,
    ordered_ids: Vec<String>,
) -> Result<Vec<Project>, AppError> {
    let parsed_ids = ordered_ids
        .iter()
        .map(|raw| ProjectId::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let repo = std::sync::Arc::new(storage.project_repository());
    let service = locops_core::application::ProjectService::new(repo);
    let updated = service.reorder_projects(&parsed_ids)?;
    tracing::info!(count = updated.len(), "Reordered projects");
    Ok(updated)
}

/// Queries storage status and counts.
#[cfg(not(test))]
#[tauri::command]
fn storage_get_stats(
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<StorageInfo, AppError> {
    let db = storage.require_ready()?;
    handle_get_stats(&db)
}

/// Lists all projects stored in the SQLite database.
#[cfg(not(test))]
#[tauri::command]
fn storage_list_projects(
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Vec<Project>, AppError> {
    let db = storage.require_ready()?;
    handle_list_projects(&db)
}

/// Creates a new project and persists it in SQLite storage.
#[cfg(not(test))]
#[tauri::command]
fn storage_create_project(
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Project, AppError> {
    let db = storage.require_ready()?;
    handle_create_project(&db, name, root_path, icon, icon_color)
}

/// Updates an existing project's name, root path, icon, and icon color in SQLite storage.
#[cfg(not(test))]
#[tauri::command]
fn storage_update_project(
    id: String,
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Project, AppError> {
    let db = storage.require_ready()?;
    handle_update_project(&db, &id, name, root_path, icon, icon_color)
}

/// Deletes a project by ID from SQLite storage, cleans up route-bound firewall ports,
/// performs best-effort Caddy sync when active routes were cascaded, and records a snapshot.
#[cfg(not(test))]
#[tauri::command]
async fn storage_delete_project(
    id: String,
    app: tauri::AppHandle,
    storage: tauri::State<'_, storage_state::ManagedStorage>,
    firewall_service: tauri::State<'_, std::sync::Arc<firewall::NativeFirewallService>>,
    provider: tauri::State<'_, std::sync::Arc<locops_gateway::CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, std::sync::Arc<dyn locops_core::ports::SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<bool, AppError> {
    use locops_core::domain::{AdminApiStatus, Route, RouteStatus};
    use locops_core::ports::RouteRepositoryPort;

    let db = storage.require_ready()?;
    let fw = firewall_service.inner().clone();
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let (deleted, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let parsed_pid = ProjectId::parse(&id).ok();
        let project_name = parsed_pid
            .as_ref()
            .and_then(|pid| db.project_repository().get_project(pid).ok().flatten())
            .map(|p| p.name)
            .unwrap_or_else(|| id.clone());
        let project_routes: Vec<Route> = parsed_pid
            .as_ref()
            .and_then(|pid| db.route_repository().list_routes_for_project(pid).ok())
            .unwrap_or_default();
        let routes_count = project_routes.len();
        let had_active_routes = project_routes
            .iter()
            .any(|r| r.status == RouteStatus::Active);
        let route_ids: Vec<String> = project_routes
            .into_iter()
            .map(|r| r.id.to_string())
            .collect();

        let deleted = handle_delete_project(&db, &id)?;
        let fw_outcome = if deleted && !route_ids.is_empty() {
            let fw_res = firewall::remove_route_bound_firewall_rules(&fw, &route_ids);

            if had_active_routes
                && matches!(
                    provider.discover_caddy().admin_api_status,
                    AdminApiStatus::Reachable { .. }
                )
            {
                if let Ok(all_remaining) = db.route_repository().list_all_routes() {
                    let remaining_active: Vec<Route> = all_remaining
                        .into_iter()
                        .filter(|r| r.status == RouteStatus::Active)
                        .collect();
                    match routes::collect_custom_cert_pems(
                        &db,
                        &remaining_active,
                        secret_store.as_ref(),
                    ) {
                        Ok(custom_cert_pems) => {
                            if let Err(err) = provider.apply_candidate_with_custom_cert_pems(
                                &remaining_active,
                                &custom_cert_pems,
                            ) {
                                tracing::warn!(
                                    project_id = %id,
                                    error = %err,
                                    "Best-effort Caddy sync after project deletion failed"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                project_id = %id,
                                error = %err,
                                "Failed collecting custom certs for Caddy sync after project deletion"
                            );
                        }
                    }
                }
            }

            let _ = gateway::record_storage_snapshot_if_changed(
                &db,
                provider.as_ref(),
                secret_store.as_ref(),
                &runtime_tls_dir,
                "route_change",
                Some(&format!(
                    "Deleted project {project_name} ({routes_count} routes)"
                )),
            );
            firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &db);

            Some(fw_res)
        } else {
            None
        };
        Ok::<_, AppError>((deleted, fw_outcome))
    })
    .await
    .map_err(|e| AppError::internal(format!("storage_delete_project task join error: {e}")))??;

    if let Some(outcome) = fw_outcome {
        firewall::emit_route_firewall_sync_events(&app, &outcome);
    }
    Ok(deleted)
}

/// Persists explicit project ordering and returns the reordered project list.
#[cfg(not(test))]
#[tauri::command]
fn storage_reorder_projects(
    ordered_ids: Vec<String>,
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Vec<Project>, AppError> {
    let db = storage.require_ready()?;
    handle_reorder_projects(&db, ordered_ids)
}

#[cfg(not(test))]
#[tauri::command]
async fn storage_pick_project_folder(
    initial_path: Option<String>,
) -> Result<Option<String>, AppError> {
    let mut dialog = rfd::AsyncFileDialog::new().set_title("Select Project Folder");
    if let Some(ref raw_dir) = initial_path {
        let trimmed = raw_dir.trim();
        if !trimmed.is_empty() {
            let p = std::path::Path::new(trimmed);
            if p.is_dir() {
                dialog = dialog.set_directory(p);
            }
        }
    }
    let folder = dialog.pick_folder().await;
    Ok(folder.map(|f| f.path().to_string_lossy().to_string()))
}

/// Returns log file directory diagnostics and active log file size asynchronously.
#[cfg(not(test))]
#[tauri::command]
async fn logging_get_info(paths: tauri::State<'_, AppPaths>) -> Result<LogInfo, AppError> {
    let log_dir = paths.log_dir.clone();
    tauri::async_runtime::spawn_blocking(move || get_log_info(&log_dir))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining logging_get_info task: {e}")))?
}

/// Reads the last N lines from the active log file asynchronously.
#[cfg(not(test))]
#[tauri::command]
async fn logging_get_recent_logs(
    limit: Option<usize>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Vec<String>, AppError> {
    let log_dir = paths.log_dir.clone();
    tauri::async_runtime::spawn_blocking(move || read_recent_logs(&log_dir, limit))
        .await
        .map_err(|e| {
            AppError::internal(format!("Failed joining logging_get_recent_logs task: {e}"))
        })?
}

pub(crate) fn handle_locale_get_catalog(
    paths: &paths::AppPaths,
) -> Result<LocaleCatalog, AppError> {
    Ok(scan_locale_catalog(&paths.user_locales_dir()))
}

pub(crate) fn handle_locale_load_pack(
    paths: &paths::AppPaths,
    tag: &str,
) -> Result<LocalePack, AppError> {
    read_locale_pack(&paths.user_locales_dir(), tag)
}

pub(crate) fn handle_locale_get_template() -> Result<String, AppError> {
    Ok(generate_locale_template())
}

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn handle_locale_open_folder(paths: &paths::AppPaths) -> Result<bool, AppError> {
    let dir = paths.user_locales_dir();
    let _ = std::fs::create_dir_all(&dir);

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&dir)
            .spawn()
            .map_err(|e| {
                AppError::new(
                    locops_core::domain::app_error::ErrorCode::IoError,
                    locops_core::domain::app_error::ErrorCategory::Platform,
                    format!("Failed to open directory in explorer: {e}"),
                )
            })?;
    }

    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&dir)
            .spawn()
            .map_err(|e| {
                AppError::new(
                    locops_core::domain::app_error::ErrorCode::IoError,
                    locops_core::domain::app_error::ErrorCategory::Platform,
                    format!("Failed to open directory with xdg-open: {e}"),
                )
            })?;
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&dir)
            .spawn()
            .map_err(|e| {
                AppError::new(
                    locops_core::domain::app_error::ErrorCode::IoError,
                    locops_core::domain::app_error::ErrorCategory::Platform,
                    format!("Failed to open directory with open: {e}"),
                )
            })?;
    }

    Ok(true)
}

/// Queries the complete localization catalog and diagnostics asynchronously.
#[cfg(not(test))]
#[tauri::command]
async fn locale_get_catalog(paths: tauri::State<'_, AppPaths>) -> Result<LocaleCatalog, AppError> {
    let paths_clone = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_locale_get_catalog(&paths_clone))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining locale_get_catalog task: {e}")))?
}

/// Loads a specific external locale pack by tag asynchronously.
#[cfg(not(test))]
#[tauri::command]
async fn locale_load_pack(
    tag: String,
    paths: tauri::State<'_, AppPaths>,
) -> Result<LocalePack, AppError> {
    let paths_clone = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_locale_load_pack(&paths_clone, &tag))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining locale_load_pack task: {e}")))?
}

/// Generates a starter translation template JSON string.
#[cfg(not(test))]
#[tauri::command]
fn locale_get_template() -> Result<String, AppError> {
    handle_locale_get_template()
}

/// Opens a native Save As dialog and writes the starter localization JSON template.
#[cfg(not(test))]
#[tauri::command]
async fn locale_save_template_file() -> Result<Option<String>, AppError> {
    let dialog = rfd::AsyncFileDialog::new()
        .set_title("Save LocOps Localization Template")
        .set_file_name("locops-locale-template.json")
        .add_filter("JSON", &["json"]);
    let Some(file) = dialog.save_file().await else {
        return Ok(None);
    };
    let path = file.path().to_path_buf();
    let content = handle_locale_get_template()?;
    tauri::async_runtime::spawn_blocking(move || std::fs::write(&path, content).map(|()| path))
        .await
        .map_err(|e| AppError::internal(format!("Locale template save task failed: {e}")))?
        .map(|p| Some(p.to_string_lossy().to_string()))
        .map_err(|e| AppError::io(format!("Failed to save locale template file: {e}")))
}

/// Opens the user locales folder in the native file manager.
#[cfg(not(test))]
#[tauri::command]
fn locale_open_folder(paths: tauri::State<AppPaths>) -> Result<bool, AppError> {
    handle_locale_open_folder(&paths)
}

pub(crate) fn window_state_flags() -> tauri_plugin_window_state::StateFlags {
    tauri_plugin_window_state::StateFlags::SIZE
        | tauri_plugin_window_state::StateFlags::POSITION
        | tauri_plugin_window_state::StateFlags::MAXIMIZED
}

/// Initializes and runs the LocOps desktop application.
///
/// # Panics
/// Panics if Tauri runtime fails to initialize.
#[cfg(not(test))]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use tauri::Manager;
    use tauri_plugin_window_state::AppHandleExt;
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            tray::hide_tray_menu_window(app);
            tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            tauri_plugin_window_state::Builder::new()
                .with_state_flags(window_state_flags())
                .with_denylist(&["tray-menu"])
                .build(),
        )
        .setup(|app| {
            let has_saved_window_state = app
                .path()
                .app_config_dir()
                .map(|dir| dir.join(tauri_plugin_window_state::DEFAULT_FILENAME).exists())
                .unwrap_or(false);
            if let Some(main_window) = app.get_webview_window("main") {
                if !has_saved_window_state {
                    let _ = main_window.maximize();
                }
                #[cfg(target_os = "windows")]
                if let Ok(hwnd) = main_window.hwnd() {
                    locops_platform::windows::apply_windows_rounded_corners(hwnd.0 as isize);
                }
            }
            let app_handle = app.handle();
            let paths = paths::AppPaths::from_app(app_handle)?;

            // Initialize structured logging early in lifecycle
            let guards = match logging::init_logging(&paths.log_dir) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("Warning: Failed to initialize file logger: {e}");
                    None
                }
            };

            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                log_dir = %paths.log_dir.display(),
                data_dir = %paths.data_dir.display(),
                "Initializing LocOps desktop application"
            );

            let _ = std::fs::create_dir_all(&paths.data_dir);
            let _ = std::fs::create_dir_all(paths.backups_dir());
            let _ = std::fs::create_dir_all(paths.user_locales_dir());
            let _ = std::fs::create_dir_all(paths.certificates_dir());

            let (active_aumid, desktop_icon_ico) = {
                #[cfg(target_os = "windows")]
                {
                    let ico_dest = paths.data_dir.join("locops-icon.ico");
                    let ico_bytes = include_bytes!("../icons/icon.ico");
                    let ico_stale = std::fs::read(&ico_dest)
                        .map(|existing| existing.as_slice() != ico_bytes)
                        .unwrap_or(true);
                    if ico_stale {
                        let _ = std::fs::write(&ico_dest, ico_bytes);
                    }

                    let png_dest = paths.data_dir.join("locops-icon.png");
                    let png_bytes = include_bytes!("../icons/icon.png");
                    let png_stale = std::fs::read(&png_dest)
                        .map(|existing| existing.as_slice() != png_bytes)
                        .unwrap_or(true);
                    if png_stale {
                        let _ = std::fs::write(&png_dest, png_bytes);
                    }

                    let aumid = match locops_platform::windows::notifications::register_windows_aumid(
                        "com.locops.desktop",
                        "LocOps",
                        Some(&ico_dest),
                        Some(&png_dest),
                    ) {
                        Ok(reg) => {
                            tracing::info!(
                                aumid = %reg.aumid,
                                portable_isolated = reg.is_portable_isolated,
                                "Registered Windows desktop notification identity"
                            );
                            reg.aumid
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Failed registering Windows AUMID; desktop notifications may use fallback"
                            );
                            "com.locops.desktop".to_string()
                        }
                    };
                    (aumid, ico_dest.is_file().then_some(ico_dest))
                }
                #[cfg(not(target_os = "windows"))]
                {
                    ("com.locops.desktop".to_string(), None::<std::path::PathBuf>)
                }
            };
            #[cfg(target_os = "windows")]
            app.manage(ActiveDesktopNotificationState {
                aumid: active_aumid,
                icon_ico_path: desktop_icon_ico,
            });
            #[cfg(not(target_os = "windows"))]
            {
                let _ = desktop_icon_ico;
                app.manage(ActiveDesktopNotificationState {
                    aumid: active_aumid,
                });
            }

            let initial_minimize_to_tray = settings::handle_settings_get(&paths)
                .map(|s| s.minimize_to_tray)
                .unwrap_or(true);
            let tray_state = tray::TrayState::default();
            tray_state.minimize_to_tray.store(
                initial_minimize_to_tray,
                std::sync::atomic::Ordering::Relaxed,
            );
            app.manage(tray_state);
            let _ = tray::build_tray(app)?;

            let secret_store: std::sync::Arc<dyn locops_core::ports::SecretStorePort> =
                locops_secrets::create_default_secret_store(&paths.secrets_dir());
            let managed_storage = storage_state::ManagedStorage::from_open_result_with_secret_store(
                SqliteStorage::open(paths.database_path(), paths.backups_dir()),
                paths.database_path(),
                Some(std::sync::Arc::clone(&secret_store)),
            );

            if let Ok(ready_storage) = managed_storage.require_ready() {
                match ready_storage.migrate_legacy_plaintext_route_headers() {
                    Ok(count) if count > 0 => {
                        tracing::info!(
                            migrated_route_headers = count,
                            "Externalized legacy plaintext sensitive route headers into SecretStore"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed migrating legacy plaintext route headers");
                    }
                }
                let migrated_keys = certificates::migrate_legacy_private_keys(
                    &ready_storage,
                    secret_store.as_ref(),
                    &paths,
                );
                if migrated_keys > 0 {
                    tracing::info!(
                        migrated_keys,
                        "Migrated legacy custom TLS private keys into SecretStore"
                    );
                }
            } else {
                tracing::warn!(
                    db_path = ?paths.database_path(),
                    "Primary SQLite database entered explicit recovery mode (no in-memory fallback)"
                );
            }

            let platform_adapter = locops_platform::NativePlatformAdapter::new();
            let gateway_provider = std::sync::Arc::new(
                locops_gateway::CaddyGatewayProvider::with_service_discovery(std::sync::Arc::new(
                    platform_adapter.clone(),
                )),
            );

            app.manage(paths);
            app.manage(managed_storage);
            app.manage(secret_store);
            app.manage(updater::ManagedUpdaterState::from_app(app.handle()));
            app.manage(platform_adapter);
            let helper_session_token = locops_platform::helper::generate_session_token();
            app.manage(
                locops_platform::NativePrivilegedHelperAdapter::new()
                    .with_session_token(helper_session_token),
            );
            app.manage(locops_platform::NativeHostsFileReader::new());
            app.manage(locops_platform::ManagedHostsManager::new());
            app.manage(locops_platform::NativeDnsResolver::new());
            app.manage(locops_platform::NativeCaTrustAdapter::new());
            app.manage(locops_platform::NativeNetworkProbeAdapter::new());
            app.manage(locops_docker::NativeDockerDiscoveryAdapter::new());
            app.manage(backup::ManagedBackupSessions::new());
            app.manage(gateway_provider);
            app.manage(std::sync::Arc::new(
                firewall::create_native_firewall_service(),
            ));
            if let Some(g) = guards {
                app.manage(g);
            }

            tracing::info!("LocOps application setup completed successfully");
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                match event {
                    tauri::WindowEvent::CloseRequested { api, .. } => {
                        let _ = window.app_handle().save_window_state(window_state_flags());
                        let tray_state = window.state::<tray::TrayState>();
                        if tray_state
                            .minimize_to_tray
                            .load(std::sync::atomic::Ordering::Relaxed)
                        {
                            api.prevent_close();
                            let _ = window.hide();
                        } else {
                            tray::destroy_tray_menu_window(window.app_handle());
                            #[cfg(target_os = "windows")]
                            locops_platform::windows::shutdown_elevated_session_broker();
                            window.app_handle().exit(0);
                        }
                    }
                    tauri::WindowEvent::Destroyed => {
                        tray::destroy_tray_menu_window(window.app_handle());
                        #[cfg(target_os = "windows")]
                        locops_platform::windows::shutdown_elevated_session_broker();
                        window.app_handle().exit(0);
                    }
                    _ => {}
                }
            } else if window.label() == tray::TRAY_MENU_WINDOW_LABEL {
                if let tauri::WindowEvent::Focused(false) = event {
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            app_get_paths,
            storage_get_stats,
            storage_list_projects,
            storage_create_project,
            storage_update_project,
            storage_delete_project,
            storage_reorder_projects,
            storage_pick_project_folder,
            storage_state::storage_get_health,
            storage_state::storage_restore_latest_backup,
            storage_state::storage_reinitialize_fresh,
            settings::settings_get,
            settings::settings_update,
            settings::settings_import_legacy,
            logging_get_info,
            logging_get_recent_logs,
            locale_get_catalog,
            locale_load_pack,
            locale_get_template,
            locale_save_template_file,
            locale_open_folder,
            theme::theme_list_catalog,
            theme::theme_list_all_tokens,
            theme::theme_get_tokens,
            theme::theme_open_folder,
            theme::theme_get_template,
            theme::theme_save_template_file,
            theme::theme_save_user_theme,
            theme::theme_delete_user_theme,
            tray::tray_set_minimize_to_tray,
            tray::tray_get_minimize_to_tray,
            tray::tray_update_status,
            tray::tray_hide_menu,
            tray::tray_resize_menu,
            tray::tray_get_main_visible,
            tray::tray_toggle_main_window,
            tray::tray_show_main_and_navigate,
            tray::tray_quit_app,
            notification_send_desktop,
            platform::platform_get_capabilities,
            platform::platform_check_port,
            platform::platform_query_service,
            platform::platform_find_executable,
            platform::platform_is_process_running,
            platform::open_external_url,
            gateway::gateway_get_info,
            gateway::gateway_get_capabilities,
            gateway::gateway_get_status,
            gateway::gateway_inspect_config,
            gateway::gateway_validate_candidate,
            gateway::gateway_apply_candidate,
            gateway::gateway_rollback,
            gateway::gateway_get_diagnostics,
            gateway::gateway_caddy_discover,
            gateway::gateway_caddy_select_binary,
            gateway::gateway_caddy_start,
            gateway::gateway_caddy_stop,
            gateway::gateway_caddy_restart,
            gateway::gateway_caddy_enable,
            gateway::gateway_caddy_disable,
            gateway::gateway_caddy_install_service,
            gateway::gateway_caddy_uninstall_service,
            gateway::gateway_caddy_remove_bundled_files,
            gateway::gateway_caddy_download_bundled,
            gateway::gateway_caddy_assess_lifecycle,
            gateway::gateway_caddy_inspect_config,
            gateway::gateway_caddy_import_preview,
            gateway::gateway_caddy_apply_import,
            gateway::gateway_caddy_validate_config,
            gateway::gateway_caddy_apply_config,
            gateway::gateway_caddy_rollback_config,
            gateway::gateway_list_config_snapshots,
            gateway::gateway_get_config_snapshot,
            gateway::gateway_rollback_to_snapshot,
            gateway::gateway_create_config_checkpoint,
            gateway::gateway_diff_config_snapshots,
            gateway::gateway_update_snapshot_metadata,
            gateway::gateway_list_saved_configs,
            gateway::gateway_get_saved_config,
            gateway::gateway_convert_config_format,
            gateway::gateway_save_config,
            gateway::gateway_apply_saved_config,
            gateway::gateway_delete_saved_config,
            gateway::gateway_delete_config_snapshot,
            domains::domain_registry_list,
            domains::domain_registry_register,
            domains::domain_registry_delete,
            domains::domain_registry_sync_routes,
            domains::domain_diagnose,
            domains::domain_inspect_hosts_file,
            domains::domain_hosts_upsert_entry,
            domains::domain_hosts_remove_entry,
            routes::routes_list,
            routes::routes_get,
            routes::routes_create,
            routes::routes_update,
            routes::routes_delete,
            routes::routes_toggle_status,
            routes::routes_toggle_project_status,
            routes::routes_probe_backend,
            routes::routes_preview_caddyfile,
            routes::routes_apply_to_gateway,
            certificates::certificates_list,
            certificates::certificates_get,
            certificates::certificates_import,
            certificates::certificates_delete,
            certificates::certificates_get_ca_status,
            certificates::certificates_export_ca_root,
            certificates::certificates_trust_ca,
            certificates::certificates_untrust_ca,
            firewall::firewall_get_gateway_ports_status,
            firewall::firewall_open_gateway_ports,
            firewall::firewall_close_gateway_ports,
            firewall::firewall_list_rules,
            firewall::firewall_apply_rule,
            firewall::firewall_toggle_action,
            firewall::firewall_remove_rule,
            firewall::firewall_check_port_status,
            firewall::firewall_open_os_console,
            diagnostics::diagnostics_run_network,
            diagnostics::diagnostics_build_redacted_bundle,
            diagnostics::diagnostics_export_bundle_file,
            docker::docker_discover_containers,
            docker::docker_probe_published_port,
            docker::docker_suggest_quick_route,
            backup::backup_export_bundle_file,
            backup::backup_select_import_file,
            backup::backup_repreview_import,
            backup::backup_apply_import,
            updater::updater_get_status,
            updater::updater_check,
            updater::updater_install,
        ])
        .build(tauri::generate_context!())
        .expect("error while building LocOps application")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let paths = app_handle.state::<paths::AppPaths>();
                certificates::cleanup_runtime_tls_dir(&paths);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{
        app_version, handle_create_project, handle_delete_project, handle_get_stats,
        handle_list_projects, handle_locale_get_catalog, handle_locale_get_template,
        handle_locale_load_pack, handle_update_project, paths::AppPaths, SqliteStorage,
    };
    use locops_core::domain::app_error::ErrorCode;
    use tempfile::tempdir;

    #[test]
    fn test_app_version() {
        let ver = app_version();
        assert_eq!(ver, env!("CARGO_PKG_VERSION"));
        assert_eq!(ver.split('.').count(), 3);
    }

    #[test]
    fn test_localization_command_handlers() {
        let dir = tempdir().expect("tempdir failed");
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            config_dir: dir.path().join("config"),
            log_dir: dir.path().join("logs"),
            cache_dir: dir.path().join("cache"),
            resource_dir: dir.path().join("resources"),
        };
        std::fs::create_dir_all(paths.user_locales_dir()).expect("mkdir failed");

        // Initial scan contains built-ins
        let catalog = handle_locale_get_catalog(&paths).expect("get_catalog failed");
        assert_eq!(catalog.locales.len(), 2);
        assert!(catalog
            .locales
            .iter()
            .any(|l| l.tag == "ru-RU" && l.is_builtin));
        assert!(catalog
            .locales
            .iter()
            .any(|l| l.tag == "en-US" && l.is_builtin));
        assert!(catalog.diagnostics.is_empty());

        // Template generator
        let tpl = handle_locale_get_template().expect("get_template failed");
        assert!(tpl.contains("\"tag\": \"xx-XX\""));

        // Write a valid external locale pack
        let de_path = paths.user_locales_dir().join("de-DE.json");
        let de_json = r#"{
            "schemaVersion": 1,
            "tag": "de-DE",
            "nativeName": "Deutsch",
            "englishName": "German",
            "direction": "ltr",
            "messages": {
                "app.title": "LocOps",
                "nav.projects": "Projekte"
            }
        }"#;
        std::fs::write(&de_path, de_json).expect("write failed");

        // Load pack
        let pack = handle_locale_load_pack(&paths, "de-DE").expect("load_pack failed");
        assert_eq!(pack.metadata.tag, "de-DE");
        assert_eq!(
            pack.messages.get("nav.projects").map(String::as_str),
            Some("Projekte")
        );

        // Load non-existent pack fails with InvalidLocalePack
        let bad = handle_locale_load_pack(&paths, "non-existent");
        assert!(bad.is_err());
        assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidLocalePack);

        // Catalog now includes de-DE
        let updated_catalog = handle_locale_get_catalog(&paths).expect("get_catalog failed");
        assert_eq!(updated_catalog.locales.len(), 3);
        let de = updated_catalog
            .locales
            .iter()
            .find(|l| l.tag == "de-DE")
            .unwrap();
        assert_eq!(de.native_name, "Deutsch");
        assert!(!de.is_builtin);
    }

    #[test]
    fn test_storage_command_handlers() {
        let storage = SqliteStorage::open_in_memory().expect("in-memory db open failed");

        // Initial stats
        let stats = handle_get_stats(&storage).expect("get_stats failed");
        assert_eq!(stats.schema_version, locops_storage::CURRENT_SCHEMA_VERSION);
        assert_eq!(stats.projects_count, 0);
        assert_eq!(stats.routes_count, 0);

        // Create project
        let project = handle_create_project(
            &storage,
            "LocOps Core Web".to_string(),
            Some("/var/www/test".to_string()),
            Some("server".to_string()),
            Some("emerald".to_string()),
        )
        .expect("create_project failed");
        assert_eq!(project.name, "LocOps Core Web");
        assert_eq!(project.icon, "server");
        assert_eq!(project.icon_color, "emerald");

        // Update project
        let updated = handle_update_project(
            &storage,
            &project.id.to_string(),
            "LocOps API".to_string(),
            None,
            Some("rocket".to_string()),
            Some("#7c3aed".to_string()),
        )
        .expect("update_project failed");
        assert_eq!(updated.name, "LocOps API");
        assert_eq!(updated.root_path, None);
        assert_eq!(updated.icon, "rocket");
        assert_eq!(updated.icon_color, "#7c3aed");

        // List projects
        let projects = handle_list_projects(&storage).expect("list_projects failed");
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "LocOps API");
        assert_eq!(projects[0].icon, "rocket");
        assert_eq!(projects[0].icon_color, "#7c3aed");

        // Stats reflect new project
        let stats = handle_get_stats(&storage).expect("get_stats failed");
        assert_eq!(stats.projects_count, 1);

        // Delete project
        let deleted = handle_delete_project(&storage, &project.id.to_string())
            .expect("delete_project failed");
        assert!(deleted);

        let projects_after = handle_list_projects(&storage).expect("list_projects failed");
        assert!(projects_after.is_empty());

        // Error handling test: invalid UUID returns AppError with ValidationFailed
        let bad_del = handle_delete_project(&storage, "not-a-valid-uuid");
        assert!(bad_del.is_err());
        let err = bad_del.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn test_route_command_handlers() {
        use crate::routes::{
            handle_create_route, handle_delete_route, handle_get_route, handle_list_routes,
            handle_preview_caddyfile, handle_probe_backend, handle_toggle_route_status,
            handle_update_route, CreateRoutePayload, UpdateRoutePayload,
        };
        use locops_core::domain::{HeaderDirection, HeaderRule, RouteStatus};
        use locops_gateway::CaddyGatewayProvider;

        let storage = SqliteStorage::open_in_memory().expect("in-memory db open failed");
        let provider = CaddyGatewayProvider::simulated();
        let secret_store = locops_secrets::InMemorySecretStore::new();
        let tls_dir = tempdir().expect("tempdir failed");
        let runtime_tls_dir = tls_dir.path().join("runtime-tls");

        // 1. Create project first
        let project =
            handle_create_project(&storage, "Web App".to_string(), None, None, None).unwrap();

        // 2. Create route
        let payload = CreateRoutePayload {
            project_id: project.id.to_string(),
            domain: "my-app.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3000,
            tls_mode: Some("internal".to_string()),
            websocket_support: true,
            custom_headers: vec![HeaderRule::new("X-Test", "123", HeaderDirection::Request)],
            auto_apply: false,
        };

        let route = handle_create_route(
            &storage,
            &provider,
            &secret_store,
            &runtime_tls_dir,
            payload,
        )
        .expect("create route");
        assert_eq!(route.domain.as_str(), "my-app.locops.test");
        assert_eq!(route.status, RouteStatus::Inactive);
        assert!(route.websocket_support);
        assert_eq!(route.custom_headers.len(), 1);

        // 3. Get route by ID
        let fetched = handle_get_route(&storage, &route.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(fetched.id, route.id);

        // 4. List routes
        let list = handle_list_routes(&storage, None).unwrap();
        assert_eq!(list.len(), 1);

        // 5. Toggle status to Active
        let toggled = handle_toggle_route_status(
            &storage,
            &provider,
            &secret_store,
            &runtime_tls_dir,
            &route.id.to_string(),
            true,
            Some(false),
        )
        .unwrap();
        assert_eq!(toggled.status, RouteStatus::Active);

        // 6. Preview Caddyfile
        let preview =
            handle_preview_caddyfile(&storage, &provider, &secret_store, &runtime_tls_dir).unwrap();
        assert_eq!(preview.active_routes_count, 1);
        assert!(preview.caddyfile_preview.contains("my-app.locops.test {"));
        assert!(preview
            .caddyfile_preview
            .contains("header_up X-Test \"123\""));

        // 7. Update route
        let update_payload = UpdateRoutePayload {
            id: route.id.to_string(),
            project_id: Some(project.id.to_string()),
            domain: "updated-app.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 5000,
            tls_mode: Some("disabled".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: false,
        };
        let updated = handle_update_route(
            &storage,
            &provider,
            &secret_store,
            &runtime_tls_dir,
            update_payload,
        )
        .unwrap();
        assert_eq!(updated.domain.as_str(), "updated-app.locops.test");
        assert_eq!(updated.target.port(), 5000);
        assert!(!updated.websocket_support);

        // 8. Probe backend
        let probe = handle_probe_backend("127.0.0.1", 5000, Some(100));
        assert_eq!(probe.target.port(), 5000);

        // 9. Delete route
        let deleted = handle_delete_route(
            &storage,
            &provider,
            &secret_store,
            &runtime_tls_dir,
            &route.id.to_string(),
            Some(false),
        )
        .unwrap();
        assert!(deleted);
        assert!(handle_list_routes(&storage, None).unwrap().is_empty());
    }

    #[test]
    fn test_handle_reorder_projects_persists_order() {
        let storage = SqliteStorage::open_in_memory().expect("in-memory db");
        let a = handle_create_project(&storage, "A".to_string(), None, None, None).expect("A");
        let b = handle_create_project(&storage, "B".to_string(), None, None, None).expect("B");
        let c = handle_create_project(&storage, "C".to_string(), None, None, None).expect("C");

        let reordered = super::handle_reorder_projects(
            &storage,
            vec![c.id.to_string(), a.id.to_string(), b.id.to_string()],
        )
        .expect("reorder");
        assert_eq!(
            reordered.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![c.id, a.id, b.id]
        );

        let listed = handle_list_projects(&storage).expect("list after reorder");
        assert_eq!(
            listed.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![c.id, a.id, b.id]
        );
    }
}
