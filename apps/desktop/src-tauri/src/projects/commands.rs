use super::handlers::{
    handle_create_project, handle_delete_project, handle_get_stats, handle_list_projects,
    handle_reorder_projects, handle_update_project, StorageInfo,
};
use crate::{firewall, gateway, paths::AppPaths, routes, storage_state};
use locops_core::domain::app_error::AppError;
use locops_core::domain::models::{Project, ProjectId};

/// Queries storage status and counts.
#[tauri::command]
pub fn storage_get_stats(
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<StorageInfo, AppError> {
    let db = storage.require_ready()?;
    handle_get_stats(&db)
}

/// Lists all projects stored in the SQLite database.
#[tauri::command]
pub fn storage_list_projects(
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Vec<Project>, AppError> {
    let db = storage.require_ready()?;
    handle_list_projects(&db)
}

/// Creates a new project and persists it in SQLite storage.
#[tauri::command]
pub fn storage_create_project(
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
#[tauri::command]
pub fn storage_update_project(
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
#[tauri::command]
pub async fn storage_delete_project(
    id: String,
    app: tauri::AppHandle,
    storage: tauri::State<'_, storage_state::ManagedStorage>,
    firewall_service: tauri::State<'_, std::sync::Arc<firewall::NativeFirewallService>>,
    provider: tauri::State<'_, std::sync::Arc<locops_gateway::CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, std::sync::Arc<dyn locops_core::ports::SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<bool, AppError> {
    use locops_core::domain::{AdminApiStatus, Route, RouteStatus};
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};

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
#[tauri::command]
pub fn storage_reorder_projects(
    ordered_ids: Vec<String>,
    storage: tauri::State<storage_state::ManagedStorage>,
) -> Result<Vec<Project>, AppError> {
    let db = storage.require_ready()?;
    handle_reorder_projects(&db, ordered_ids)
}

#[tauri::command]
pub async fn storage_pick_project_folder(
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
