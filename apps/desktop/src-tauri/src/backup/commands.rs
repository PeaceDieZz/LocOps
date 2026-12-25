use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

use locops_core::domain::backup::{
    BackupImportPreview, BackupRestoreMode, BackupRestoreOutcome, BackupRestoreSections,
};
use locops_core::domain::AppError;
use locops_core::ports::SecretStorePort;
use locops_gateway::caddy::CaddyGatewayProvider;

use crate::paths::AppPaths;

use super::handlers::*;

#[tauri::command]
pub async fn backup_export_bundle_file(
    request: BackupExportRequest,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
) -> Result<Option<BackupExportOutcome>, AppError> {
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();
    let secret_clone = Arc::clone(&secret_store);
    let fw_clone = Arc::clone(&firewall_service);

    // Build and validate bundle first (including passphrase length check) before opening OS dialog.
    let bundle = tauri::async_runtime::spawn_blocking(move || {
        let fw_rules = if request.sections.include_managed_config {
            crate::firewall::collect_all_route_firewall_snapshots_for_storage(
                fw_clone.as_ref(),
                &storage_clone,
            )
        } else {
            Vec::new()
        };
        handle_build_backup_bundle_with_firewall(
            &storage_clone,
            &paths_clone,
            secret_clone.as_ref(),
            &request,
            &fw_rules,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Backup preparation task failed: {e}")))??;

    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let suggested = format!("locops-backup-{ts}.locops-backup.json");
    let Some(file) = rfd::AsyncFileDialog::new()
        .set_title("Export LocOps Backup")
        .set_file_name(&suggested)
        .add_filter("LocOps Backup JSON", &["json"])
        .save_file()
        .await
    else {
        return Ok(None);
    };

    let target_path = file.path().to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        let json = serde_json::to_vec_pretty(&bundle)
            .map_err(|e| AppError::internal(format!("Failed serializing backup bundle: {e}")))?;
        write_atomic_backup_file(&target_path, &json)?;
        Ok(Some(BackupExportOutcome {
            saved_path: target_path.to_string_lossy().to_string(),
            byte_size: json.len(),
            includes_encrypted_secrets: bundle.includes_encrypted_secrets,
            projects_count: bundle.payload.projects.len(),
            routes_count: bundle.payload.routes.len(),
            domains_count: bundle.payload.domains.len(),
            saved_configs_count: bundle.payload.saved_configs.len(),
            certificates_count: bundle.payload.certificates.len(),
            encrypted_tls_keys_count: bundle
                .encrypted_secrets
                .as_ref()
                .map_or(0, |e| e.tls_key_count),
            encrypted_headers_count: bundle
                .encrypted_secrets
                .as_ref()
                .map_or(0, |e| e.sensitive_header_count),
        }))
    })
    .await
    .map_err(|e| AppError::internal(format!("Backup file write task failed: {e}")))?
}

#[tauri::command]
pub async fn backup_select_import_file(
    sessions: tauri::State<'_, ManagedBackupSessions>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
) -> Result<Option<BackupImportSessionStart>, AppError> {
    let Some(file) = rfd::AsyncFileDialog::new()
        .set_title("Select LocOps Backup File")
        .add_filter("LocOps Backup JSON", &["json"])
        .pick_file()
        .await
    else {
        return Ok(None);
    };

    let selected_path = file.path().to_path_buf();
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();
    let secret_clone = Arc::clone(&secret_store);
    let provider_clone = Arc::clone(&provider);
    let fw_clone = Arc::clone(&firewall_service);

    let (canonical_path, bytes, preview) = tauri::async_runtime::spawn_blocking(move || {
        let bytes = read_bounded_backup_file(&selected_path)?;
        let canonical = fs::canonicalize(&selected_path).map_err(|e| {
            AppError::io(format!(
                "Failed resolving canonical backup path '{}': {e}",
                selected_path.display()
            ))
        })?;
        let existing_fw_ids: BTreeSet<String> =
            crate::firewall::collect_all_route_firewall_snapshots_for_storage(
                fw_clone.as_ref(),
                &storage_clone,
            )
            .into_iter()
            .map(|r| r.rule_id)
            .collect();
        let preview = handle_preview_backup_bytes_with_firewall(
            &storage_clone,
            &paths_clone,
            secret_clone.as_ref(),
            provider_clone.as_ref(),
            &bytes,
            BackupRestoreMode::Merge,
            BackupRestoreSections::default(),
            None,
            &existing_fw_ids,
        )?;
        Ok::<_, AppError>((canonical, bytes, preview))
    })
    .await
    .map_err(|e| AppError::internal(format!("Backup preview task failed: {e}")))??;

    let file_name = canonical_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.json")
        .to_string();
    let session_id = sessions.register_path(canonical_path)?;

    Ok(Some(BackupImportSessionStart {
        session_id,
        file_name,
        byte_size: bytes.len(),
        preview,
    }))
}

#[tauri::command]
pub async fn backup_repreview_import(
    request: BackupImportActionRequest,
    sessions: tauri::State<'_, ManagedBackupSessions>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
) -> Result<BackupImportPreview, AppError> {
    let target_path = sessions.resolve_path(&request.session_id)?;
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();
    let secret_clone = Arc::clone(&secret_store);
    let provider_clone = Arc::clone(&provider);
    let fw_clone = Arc::clone(&firewall_service);

    tauri::async_runtime::spawn_blocking(move || {
        let bytes = read_bounded_backup_file(&target_path)?;
        let existing_fw_ids: BTreeSet<String> =
            crate::firewall::collect_all_route_firewall_snapshots_for_storage(
                fw_clone.as_ref(),
                &storage_clone,
            )
            .into_iter()
            .map(|r| r.rule_id)
            .collect();
        handle_preview_backup_bytes_with_firewall(
            &storage_clone,
            &paths_clone,
            secret_clone.as_ref(),
            provider_clone.as_ref(),
            &bytes,
            request.restore_mode,
            request.sections.clone(),
            request.passphrase.as_deref(),
            &existing_fw_ids,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Backup re-preview task failed: {e}")))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn backup_apply_import(
    request: BackupImportActionRequest,
    app: tauri::AppHandle,
    sessions: tauri::State<'_, ManagedBackupSessions>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
) -> Result<BackupRestoreOutcome, AppError> {
    let target_path = sessions.resolve_path(&request.session_id)?;
    let session_id = request.session_id.clone();
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();
    let secret_clone = Arc::clone(&secret_store);
    let provider_clone = Arc::clone(&provider);
    let fw_clone = Arc::clone(&firewall_service);

    let (outcome, fw_sync_opt) = tauri::async_runtime::spawn_blocking(move || {
        let bytes = read_bounded_backup_file(&target_path)?;
        handle_apply_backup_bytes_with_firewall(
            &storage_clone,
            &paths_clone,
            secret_clone.as_ref(),
            provider_clone.as_ref(),
            &bytes,
            request.restore_mode,
            request.sections.clone(),
            request.passphrase.as_deref(),
            Some(fw_clone.as_ref()),
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Backup restore task failed: {e}")))??;

    if let Some(ref fw_outcome) = fw_sync_opt {
        crate::firewall::emit_route_firewall_sync_events(&app, fw_outcome);
    }

    if outcome.settings_restored {
        if let Ok(restored_settings) = crate::settings::handle_settings_get(&paths) {
            use tauri::{Emitter, Manager};
            if let Some(tray_state) = app.try_state::<crate::tray::TrayState>() {
                tray_state.minimize_to_tray.store(
                    restored_settings.minimize_to_tray,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            let _ = app.emit("locops://settings-updated", &restored_settings);
        }
    }

    sessions.remove(&session_id);
    Ok(outcome)
}
