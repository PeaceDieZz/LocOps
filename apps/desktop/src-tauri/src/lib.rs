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
pub mod notifications;
pub mod paths;
pub mod platform;
pub mod projects;
pub mod routes;
pub mod settings;
pub mod storage_state;
pub mod theme;
pub mod tray;
pub mod updater;

pub use projects::StorageInfo;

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
            app.manage(notifications::ActiveDesktopNotificationState {
                aumid: active_aumid,
                icon_ico_path: desktop_icon_ico,
            });
            #[cfg(not(target_os = "windows"))]
            {
                let _ = desktop_icon_ico;
                app.manage(notifications::ActiveDesktopNotificationState {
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
                locops_storage::SqliteStorage::open(paths.database_path(), paths.backups_dir()),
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
            projects::storage_get_stats,
            projects::storage_list_projects,
            projects::storage_create_project,
            projects::storage_update_project,
            projects::storage_delete_project,
            projects::storage_reorder_projects,
            projects::storage_pick_project_folder,
            storage_state::storage_get_health,
            storage_state::storage_restore_latest_backup,
            storage_state::storage_reinitialize_fresh,
            settings::settings_get,
            settings::settings_update,
            settings::settings_import_legacy,
            logging::logging_get_info,
            logging::logging_get_recent_logs,
            localization::locale_get_catalog,
            localization::locale_load_pack,
            localization::locale_get_template,
            localization::locale_save_template_file,
            localization::locale_open_folder,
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
            notifications::notification_send_desktop,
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
    use super::app_version;
    use crate::projects::handlers::handle_create_project;
    use locops_storage::SqliteStorage;
    use tempfile::tempdir;

    #[test]
    fn test_app_version() {
        let ver = app_version();
        assert_eq!(ver, env!("CARGO_PKG_VERSION"));
        assert_eq!(ver.split('.').count(), 3);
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
}
