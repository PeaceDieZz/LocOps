use super::{get_log_info, read_recent_logs, LogInfo};
use crate::paths::AppPaths;
use locops_core::domain::app_error::AppError;

/// Returns log file directory diagnostics and active log file size asynchronously.
#[tauri::command]
pub async fn logging_get_info(paths: tauri::State<'_, AppPaths>) -> Result<LogInfo, AppError> {
    let log_dir = paths.log_dir.clone();
    tauri::async_runtime::spawn_blocking(move || get_log_info(&log_dir))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining logging_get_info task: {e}")))?
}

/// Reads the last N lines from the active log file asynchronously.
#[tauri::command]
pub async fn logging_get_recent_logs(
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
