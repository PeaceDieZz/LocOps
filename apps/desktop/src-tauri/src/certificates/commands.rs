use std::sync::Arc;

use locops_core::domain::{AppError, CaTrustStatus, CertificateMetadata};
use locops_core::ports::SecretStorePort;
use locops_gateway::caddy::CaddyGatewayProvider;
use locops_platform::NativeCaTrustAdapter;

use crate::paths::AppPaths;

use super::handlers::*;

#[tauri::command]
pub async fn certificates_list(
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<Vec<CertificateMetadata>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_certificates(&storage, provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_list task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_get(
    id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<Option<CertificateMetadata>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_get_certificate(&storage, provider.as_ref(), &paths, &ca_trust, &id)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_get task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_import(
    payload: ImportCertificatePayload,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
) -> Result<CertificateMetadata, AppError> {
    let storage = storage.require_ready()?;
    let paths = paths.inner().clone();
    let secret_store = secret_store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_import_certificate(&storage, &paths, secret_store.as_ref(), payload)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_import task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_delete(
    id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    let paths = paths.inner().clone();
    let secret_store = secret_store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_delete_certificate(&storage, &paths, secret_store.as_ref(), &id)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_delete task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_get_ca_status(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_get_ca_status(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_get_ca_status task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_export_ca_root(
    destination_path: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<String, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_export_ca_root(provider.as_ref(), &paths, &ca_trust, destination_path)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_export_ca_root task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_trust_ca(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_trust_ca(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_trust_ca task join error: {e}")))?
}

#[tauri::command]
pub async fn certificates_untrust_ca(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_untrust_ca(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_untrust_ca task join error: {e}")))?
}
