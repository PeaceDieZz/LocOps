#[cfg(not(test))]
use super::{
    generate_locale_template, read_locale_pack, scan_locale_catalog, LocaleCatalog, LocalePack,
};
#[cfg(not(test))]
use crate::paths::AppPaths;
#[cfg(not(test))]
use locops_core::domain::app_error::AppError;

#[cfg(test)]
use super::{
    generate_locale_template, read_locale_pack, scan_locale_catalog, LocaleCatalog, LocalePack,
};
#[cfg(test)]
use crate::paths::AppPaths;
#[cfg(test)]
use locops_core::domain::app_error::AppError;

pub(crate) fn handle_locale_get_catalog(paths: &AppPaths) -> Result<LocaleCatalog, AppError> {
    Ok(scan_locale_catalog(&paths.user_locales_dir()))
}

pub(crate) fn handle_locale_load_pack(paths: &AppPaths, tag: &str) -> Result<LocalePack, AppError> {
    read_locale_pack(&paths.user_locales_dir(), tag)
}

pub(crate) fn handle_locale_get_template() -> Result<String, AppError> {
    Ok(generate_locale_template())
}

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn handle_locale_open_folder(paths: &AppPaths) -> Result<bool, AppError> {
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
pub async fn locale_get_catalog(
    paths: tauri::State<'_, AppPaths>,
) -> Result<LocaleCatalog, AppError> {
    let paths_clone = paths.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_locale_get_catalog(&paths_clone))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining locale_get_catalog task: {e}")))?
}

/// Loads a specific external locale pack by tag asynchronously.
#[cfg(not(test))]
#[tauri::command]
pub async fn locale_load_pack(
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
pub fn locale_get_template() -> Result<String, AppError> {
    handle_locale_get_template()
}

/// Opens a native Save As dialog and writes the starter localization JSON template.
#[cfg(not(test))]
#[tauri::command]
pub async fn locale_save_template_file() -> Result<Option<String>, AppError> {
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
pub fn locale_open_folder(paths: tauri::State<AppPaths>) -> Result<bool, AppError> {
    handle_locale_open_folder(&paths)
}

#[cfg(test)]
mod tests {
    use super::{handle_locale_get_catalog, handle_locale_get_template, handle_locale_load_pack};
    use crate::paths::AppPaths;
    use locops_core::domain::app_error::ErrorCode;
    use tempfile::tempdir;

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

        let tpl = handle_locale_get_template().expect("get_template failed");
        assert!(tpl.contains("\"tag\": \"xx-XX\""));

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

        let pack = handle_locale_load_pack(&paths, "de-DE").expect("load_pack failed");
        assert_eq!(pack.metadata.tag, "de-DE");
        assert_eq!(
            pack.messages.get("nav.projects").map(String::as_str),
            Some("Projekte")
        );

        let bad = handle_locale_load_pack(&paths, "non-existent");
        assert!(bad.is_err());
        assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidLocalePack);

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
}
