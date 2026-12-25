use std::sync::Arc;

use locops_core::domain::config_history::ConfigDiffReport;
use locops_core::domain::{
    AppError, CaddyConfigImportPreview, CaddyConfigInspection, CaddyConfigSourceFormat,
    CaddyDiscoveryResult, CaddyLifecycleAssessment, CaddyLifecycleOutcome, GatewayCapabilities,
    GatewayConfigSnapshot, GatewayDiagnostics, GatewayProviderInfo, GatewayStatus, RollbackOutcome,
    Route, RouteStatus, ServiceAction,
};
use locops_core::ports::{ApplyOutcome, RouteRepositoryPort, SecretStorePort, ValidationOutcome};
use locops_gateway::caddy::config::ConfigConversionResult;
use locops_gateway::caddy::discovery::CaddyDiscoveryService;
use locops_gateway::caddy::CaddyGatewayProvider;
use locops_storage::{
    GatewayConfigSnapshotEntry, GatewayConfigSnapshotSummary, GatewaySavedConfigEntry,
};

use super::handlers::*;

#[tauri::command]
pub async fn gateway_get_info(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayProviderInfo, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || Ok(handle_get_info(provider.as_ref())))
        .await
        .map_err(|e| AppError::internal(format!("Gateway info task failed: {e}")))?
}

#[tauri::command]
pub fn gateway_get_capabilities(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayCapabilities, AppError> {
    Ok(handle_get_capabilities(provider.inner().as_ref()))
}

#[tauri::command]
pub async fn gateway_get_status(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayStatus, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_get_status(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway status task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_inspect_config(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayConfigSnapshot, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_inspect_config(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway inspect task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_validate_candidate(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ValidationOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_validate_candidate(provider.as_ref(), &routes)
    })
    .await
    .map_err(|e| AppError::internal(format!("Gateway validate task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_apply_candidate(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_apply_candidate(provider.as_ref(), &routes))
        .await
        .map_err(|e| AppError::internal(format!("Gateway apply task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_rollback(
    snapshot_id: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<RollbackOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_rollback(provider.as_ref(), snapshot_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Gateway rollback task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_get_diagnostics(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<GatewayDiagnostics, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_get_diagnostics(provider.as_ref()))
        .await
        .map_err(|e| AppError::internal(format!("Gateway diagnostics task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_discover(
    custom_binary_path: Option<String>,
    custom_admin_endpoint: Option<String>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyDiscoveryResult, AppError> {
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_discover_with_platform(
            platform,
            custom_binary_path.as_deref(),
            custom_admin_endpoint.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Discovery task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_select_binary() -> Result<Option<String>, AppError> {
    let dialog = rfd::AsyncFileDialog::new().set_title("Select Caddy Executable");
    #[cfg(target_os = "windows")]
    let dialog = dialog.add_filter("Executable", &["exe"]);
    let file = dialog.pick_file().await;
    Ok(file.map(|f| f.path().to_string_lossy().to_string()))
}

#[tauri::command]
pub async fn gateway_caddy_start(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Start,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_stop(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Stop,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_restart(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Restart,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_enable(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Enable,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_disable(
    service_name: Option<String>,
    custom_binary_path: Option<String>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let path = custom_binary_path.as_deref().map(std::path::Path::new);
        let token = helper.session_token().map(str::to_string);
        handle_caddy_control_with_platform_and_token(
            platform,
            &helper,
            ServiceAction::Disable,
            service_name.as_deref(),
            path,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_install_service(
    auto_start: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    let start_immediately = auto_start.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        handle_caddy_install_service_with_platform_and_token(
            platform,
            &helper,
            start_immediately,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Install service task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_uninstall_service(
    service_name: Option<String>,
    remove_bundled_files: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleOutcome, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    let should_remove_files = remove_bundled_files.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        let mut outcome = handle_caddy_uninstall_service_with_platform_and_token(
            platform.clone(),
            &helper,
            service_name.as_deref(),
            token.as_deref(),
        )?;
        if outcome.success && should_remove_files {
            handle_caddy_remove_bundled_files_with_platform_and_token(
                platform.clone(),
                &helper,
                token.as_deref(),
            )?;
            let discovery = CaddyDiscoveryService::with_service_discovery(platform);
            outcome.discovery = discovery.discover(None, None);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Uninstall service task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_remove_bundled_files(
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<bool, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        let token = helper.session_token().map(str::to_string);
        handle_caddy_remove_bundled_files_with_platform_and_token(
            platform,
            &helper,
            token.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Remove bundled files task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_download_bundled(
    install_service: Option<bool>,
    auto_start: Option<bool>,
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyDiscoveryResult, AppError> {
    #[cfg(target_os = "windows")]
    {
        let helper = helper.inner().clone();
        let platform = Arc::new(platform.inner().clone());
        let register_service = install_service.unwrap_or(false);
        let start_immediately = auto_start.unwrap_or(true);
        tauri::async_runtime::spawn_blocking(move || {
            locops_platform::windows::download_and_stage_bundled_caddy()
                .map_err(|e| AppError::platform(e.message))?;
            if register_service {
                let token = helper.session_token().map(str::to_string);
                let outcome = handle_caddy_install_service_with_platform_and_token(
                    platform.clone(),
                    &helper,
                    start_immediately,
                    token.as_deref(),
                )?;
                if !outcome.success {
                    return Err(AppError::gateway(outcome.message));
                }
            }
            let discovery = CaddyDiscoveryService::with_service_discovery(platform);
            Ok(discovery.discover(None, None))
        })
        .await
        .map_err(|e| AppError::internal(format!("Download bundled Caddy task failed: {e}")))?
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (install_service, auto_start, helper, platform);
        Err(AppError::platform(
            "In-app bundled Caddy download is currently supported on Windows only",
        ))
    }
}

#[tauri::command]
pub async fn gateway_caddy_assess_lifecycle(
    helper: tauri::State<'_, locops_platform::NativePrivilegedHelperAdapter>,
    platform: tauri::State<'_, locops_platform::NativePlatformAdapter>,
) -> Result<CaddyLifecycleAssessment, AppError> {
    let helper = helper.inner().clone();
    let platform = Arc::new(platform.inner().clone());
    tauri::async_runtime::spawn_blocking(move || {
        Ok(handle_caddy_assess_with_platform(platform, Some(&helper)))
    })
    .await
    .map_err(|e| AppError::internal(format!("Lifecycle assessment task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_inspect_config(
    raw_caddyfile: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<CaddyConfigInspection, AppError> {
    let provider = provider.inner().clone();
    let storage_opt = storage.require_ready().ok();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_inspect_config_with_storage(
            storage_opt.as_ref(),
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            raw_caddyfile.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Inspect config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_import_preview(
    content: String,
    format: CaddyConfigSourceFormat,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<CaddyConfigImportPreview, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_import_preview(provider.as_ref(), &content, format)
    })
    .await
    .map_err(|e| AppError::internal(format!("Import preview task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_apply_import(
    mut preview: CaddyConfigImportPreview,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    let storage = storage.require_ready()?;
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        use locops_core::ports::{
            DomainRepositoryPort, ProjectRepositoryPort, RouteRepositoryPort,
        };

        let existing_routes = storage.route_repository().list_all_routes()?;
        let _ = hydrate_redacted_route_headers(&mut preview.imported_routes, &existing_routes);
        for route in &mut preview.imported_routes {
            route.status = RouteStatus::Active;
        }
        let custom_cert_pems = crate::routes::collect_custom_cert_pems(
            &storage,
            &preview.imported_routes,
            secret_store.as_ref(),
        )?;

        let outcome =
            provider.apply_import_preview_with_custom_cert_pems(&preview, &custom_cert_pems)?;
        if outcome.applied {
            let route_repo = storage.route_repository();
            let domain_repo = storage.domain_repository();
            let project_repo = storage.project_repository();

            let projects = project_repo.list_projects()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let target_project_id = if let Some(p) = projects.first() {
                p.id
            } else {
                let default_proj = locops_core::domain::Project::new("Imported Routes", None, now)?;
                project_repo.save_project(&default_proj)?;
                default_proj.id
            };

            for mut route in preview.imported_routes {
                route.project_id = target_project_id;
                route.status = RouteStatus::Active;
                route_repo.save_route(&route)?;

                let domain_entry = locops_core::domain::DomainRegistryEntry::new(
                    route.domain.clone(),
                    None,
                    Some(route.id),
                    Some(route.project_id),
                    Some("Imported from Caddy config".to_string()),
                    now,
                );
                domain_repo.save(&domain_entry)?;
            }

            let _ = record_storage_snapshot_if_changed(
                &storage,
                provider.as_ref(),
                secret_store.as_ref(),
                &runtime_tls_dir,
                "import",
                Some("Imported Caddy configuration"),
            );
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply import task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_validate_config(
    routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<ValidationOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_validate_candidate(provider.as_ref(), &routes)
    })
    .await
    .map_err(|e| AppError::internal(format!("Validate config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_apply_config(
    mut routes: Vec<Route>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let provider = provider.inner().clone();
    let storage = storage.require_ready()?;
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        for route in &routes {
            locops_core::domain::UpstreamTarget::new(route.target.host(), route.target.port())?;
            for header in &route.custom_headers {
                header.validate()?;
            }
        }
        let existing_routes = storage.route_repository().list_all_routes()?;
        let _ = hydrate_redacted_route_headers(&mut routes, &existing_routes);
        let custom_cert_pems =
            crate::routes::collect_custom_cert_pems(&storage, &routes, secret_store.as_ref())?;
        let outcome = provider.apply_candidate_with_custom_cert_pems(&routes, &custom_cert_pems)?;
        if outcome.applied {
            let _ = record_storage_snapshot_if_changed(
                &storage,
                provider.as_ref(),
                secret_store.as_ref(),
                &runtime_tls_dir,
                "apply",
                Some("Applied Gateway configuration"),
            );
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_caddy_rollback_config(
    snapshot_id: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
) -> Result<RollbackOutcome, AppError> {
    let provider = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_caddy_rollback(provider.as_ref(), snapshot_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Rollback config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_list_config_snapshots(
    limit: Option<usize>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<Vec<GatewayConfigSnapshotSummary>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_config_snapshots(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            limit,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("List config snapshots task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_get_config_snapshot(
    snapshot_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_config_snapshot(&storage, &snapshot_id))
        .await
        .map_err(|e| AppError::internal(format!("Get config snapshot task failed: {e}")))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn gateway_rollback_to_snapshot(
    snapshot_id: String,
    create_checkpoint: Option<bool>,
    restore_firewall_rules: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let should_checkpoint = create_checkpoint.unwrap_or(true);
    let should_restore_fw = restore_firewall_rules.unwrap_or(false);
    let (outcome, fw_outcome_opt) = tauri::async_runtime::spawn_blocking(move || {
        handle_rollback_to_snapshot_with_firewall(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &snapshot_id,
            should_checkpoint,
            Some(fw.as_ref()),
            should_restore_fw,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Rollback to snapshot task failed: {e}")))??;

    if let Some(ref fw_outcome) = fw_outcome_opt {
        crate::firewall::emit_route_firewall_sync_events(&app, fw_outcome);
    }
    Ok(outcome)
}

#[tauri::command]
pub async fn gateway_list_saved_configs(
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<Vec<SavedConfigSummaryDto>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_list_saved_configs(&storage))
        .await
        .map_err(|e| AppError::internal(format!("List saved configs task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_get_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewaySavedConfigEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_saved_config(&storage, &config_id))
        .await
        .map_err(|e| AppError::internal(format!("Get saved config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_convert_config_format(
    content: String,
    from_format: CaddyConfigSourceFormat,
    to_format: CaddyConfigSourceFormat,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ConfigConversionResult, AppError> {
    let provider = provider.inner().clone();
    let storage_opt = storage.require_ready().ok();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_convert_config_format_with_storage(
            storage_opt.as_ref(),
            provider.as_ref(),
            &runtime_tls_dir,
            &content,
            from_format,
            to_format,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Convert config format task failed: {e}")))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn gateway_save_config(
    name: String,
    description: Option<String>,
    source_kind: String,
    source_format: String,
    raw_content: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<GatewaySavedConfigEntry, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_save_gateway_config(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &name,
            description.as_deref(),
            &source_kind,
            &source_format,
            raw_content.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Save config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_apply_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<SnapshotRollbackOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_apply_saved_config(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &config_id,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Apply saved config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_delete_saved_config(
    config_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_delete_saved_config(&storage, &config_id))
        .await
        .map_err(|e| AppError::internal(format!("Delete saved config task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_delete_config_snapshot(
    snapshot_id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_delete_config_snapshot(&storage, &snapshot_id)
    })
    .await
    .map_err(|e| AppError::internal(format!("Delete snapshot task failed: {e}")))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn gateway_create_config_checkpoint(
    label: Option<String>,
    note: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let fw_rules = crate::firewall::collect_all_route_firewall_snapshots_for_storage(
            fw.as_ref(),
            &storage,
        );
        handle_create_config_checkpoint_with_firewall(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            label.as_deref(),
            note.as_deref(),
            &fw_rules,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Create config checkpoint task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_diff_config_snapshots(
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, crate::paths::AppPaths>,
) -> Result<ConfigDiffReport, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_diff_config_snapshots(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            base_snapshot_id.as_deref(),
            target_snapshot_id.as_deref(),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Diff config snapshots task failed: {e}")))?
}

#[tauri::command]
pub async fn gateway_update_snapshot_metadata(
    snapshot_id: String,
    label: Option<String>,
    note: Option<String>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<GatewayConfigSnapshotEntry, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_update_snapshot_metadata(&storage, &snapshot_id, label.as_deref(), note.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Update snapshot metadata task failed: {e}")))?
}
