use std::sync::Arc;

use locops_core::domain::{AppError, BackendProbeResult, Route, RoutePreviewResult};
use locops_core::ports::{ApplyOutcome, SecretStorePort};
use locops_gateway::caddy::CaddyGatewayProvider;

use crate::paths::AppPaths;
use crate::storage_state::ManagedStorage;

use super::handlers::*;

#[tauri::command]
pub async fn routes_list(
    project_id: Option<String>,
    storage: tauri::State<'_, ManagedStorage>,
) -> Result<Vec<Route>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_routes(&storage, project_id.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_list task join error: {e}")))?
}

#[tauri::command]
pub async fn routes_get(
    id: String,
    storage: tauri::State<'_, ManagedStorage>,
) -> Result<Option<Route>, AppError> {
    let storage = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_get_route(&storage, &id))
        .await
        .map_err(|e| AppError::internal(format!("routes_get task join error: {e}")))?
}

#[tauri::command]
pub async fn routes_create(
    payload: CreateRoutePayload,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_create_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            payload,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_create task join error: {e}")))?
}

#[tauri::command]
pub async fn routes_update(
    payload: UpdateRoutePayload,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let updated = handle_update_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            payload,
        )?;
        crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
        Ok(updated)
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_update task join error: {e}")))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_delete(
    id: String,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let route_id_for_fw = id.clone();
    let (deleted, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let deleted = handle_delete_route(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &id,
            auto_apply,
        )?;
        let fw_outcome = if deleted {
            let outcome =
                crate::firewall::remove_route_bound_firewall_rules(&fw, &[route_id_for_fw]);
            crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
            Some(outcome)
        } else {
            None
        };
        Ok::<_, AppError>((deleted, fw_outcome))
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_delete task join error: {e}")))??;

    if let Some(outcome) = fw_outcome {
        crate::firewall::emit_route_firewall_sync_events(&app, &outcome);
    }
    Ok(deleted)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_toggle_status(
    id: String,
    enabled: bool,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Route, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let route_id_for_fw = id.clone();
    let (route, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let route = handle_toggle_route_status(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &id,
            enabled,
            auto_apply,
        )?;
        let fw_outcome =
            crate::firewall::sync_route_bound_firewall_rules(&fw, &[route_id_for_fw], enabled);
        Ok::<_, AppError>((route, fw_outcome))
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_toggle_status task join error: {e}")))??;

    crate::firewall::emit_route_firewall_sync_events(&app, &fw_outcome);
    Ok(route)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn routes_toggle_project_status(
    project_id: String,
    enabled: bool,
    auto_apply: Option<bool>,
    app: tauri::AppHandle,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Vec<Route>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    let (updated, fw_outcome) = tauri::async_runtime::spawn_blocking(move || {
        let updated = handle_toggle_project_routes(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
            &project_id,
            enabled,
            auto_apply,
        )?;
        let route_ids: Vec<String> = updated.iter().map(|r| r.id.to_string()).collect();
        let fw_outcome = crate::firewall::sync_route_bound_firewall_rules(&fw, &route_ids, enabled);
        Ok::<_, AppError>((updated, fw_outcome))
    })
    .await
    .map_err(|e| {
        AppError::internal(format!("routes_toggle_project_status task join error: {e}"))
    })??;

    crate::firewall::emit_route_firewall_sync_events(&app, &fw_outcome);
    Ok(updated)
}

#[tauri::command]
pub async fn routes_probe_backend(
    host: String,
    port: u16,
    timeout_ms: Option<u64>,
) -> Result<BackendProbeResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || Ok(handle_probe_backend(&host, port, timeout_ms)))
        .await
        .map_err(|e| {
            AppError::new(
                locops_core::domain::ErrorCode::InternalError,
                locops_core::domain::ErrorCategory::Internal,
                format!("Failed joining routes_probe_backend task: {e}"),
            )
        })?
}

#[tauri::command]
pub async fn routes_preview_caddyfile(
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<RoutePreviewResult, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        handle_preview_caddyfile(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_preview_caddyfile task join error: {e}")))?
}

#[tauri::command]
pub async fn routes_apply_to_gateway(
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<ApplyOutcome, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let secret_store = secret_store.inner().clone();
    let fw = firewall_service.inner().clone();
    let runtime_tls_dir = paths.runtime_tls_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let outcome = handle_apply_to_gateway(
            &storage,
            provider.as_ref(),
            secret_store.as_ref(),
            &runtime_tls_dir,
        )?;
        if outcome.applied {
            crate::firewall::sync_active_snapshot_firewall_rules(fw.as_ref(), &storage);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| AppError::internal(format!("routes_apply_to_gateway task join error: {e}")))?
}
