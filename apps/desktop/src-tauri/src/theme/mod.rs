//! LocOps Theme Engine: Data-driven design token presets, validation, and discovery (LOC-0016).

pub mod model;
pub mod presets;
pub mod scanner;
pub mod template;
pub mod validator;

use crate::paths::AppPaths;
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use model::{ThemeCatalog, ThemeSummary};
use scanner::build_theme_catalog;
use std::collections::HashMap;
use std::fs;
use tauri::State;
use validator::{extract_theme_summary, validate_theme_file_content};

pub const DEFAULT_THEME_ID: &str = "locops-dark";

/// Lists the theme catalog including all 21 built-in presets and validated user themes.
#[tauri::command]
pub async fn theme_list_catalog(
    active_id: Option<String>,
    paths: State<'_, AppPaths>,
) -> Result<ThemeCatalog, AppError> {
    let user_themes_dir = paths.user_themes_dir();
    let active = active_id.unwrap_or_else(|| DEFAULT_THEME_ID.to_string());
    tauri::async_runtime::spawn_blocking(move || {
        let scanned = build_theme_catalog(&user_themes_dir, &active);
        Ok(scanned.catalog)
    })
    .await
    .map_err(|e| AppError::internal(format!("Failed joining theme_list_catalog task: {e}")))?
}

fn collect_pack_tokens(pack: &model::ThemePack) -> HashMap<String, String> {
    let mut tokens = pack.appearance.colors.clone();
    if let Some(ref radii) = pack.appearance.radii {
        for (k, v) in radii {
            tokens.insert(k.clone(), v.clone());
        }
    }
    tokens
}

/// Retrieves complete color and radius token maps for every theme in the catalog in one call
/// so instant hover previews have zero disk or IPC latency.
#[tauri::command]
pub async fn theme_list_all_tokens(
    paths: State<'_, AppPaths>,
) -> Result<HashMap<String, HashMap<String, String>>, AppError> {
    let user_themes_dir = paths.user_themes_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let scanned = build_theme_catalog(&user_themes_dir, DEFAULT_THEME_ID);
        let mut map = HashMap::with_capacity(scanned.all_packs.len());
        for (id, pack) in scanned.all_packs {
            map.insert(id, collect_pack_tokens(&pack));
        }
        Ok(map)
    })
    .await
    .map_err(|e| AppError::internal(format!("Failed joining theme_list_all_tokens task: {e}")))?
}

/// Retrieves the complete token map (colors + optional radii) for a given theme ID.
#[tauri::command]
pub async fn theme_get_tokens(
    id: String,
    paths: State<'_, AppPaths>,
) -> Result<HashMap<String, String>, AppError> {
    let user_themes_dir = paths.user_themes_dir();
    tauri::async_runtime::spawn_blocking(move || {
        let scanned = build_theme_catalog(&user_themes_dir, &id);
        if let Some(pack) = scanned.all_packs.get(&id) {
            Ok(collect_pack_tokens(pack))
        } else {
            Err(AppError::new(
                ErrorCode::InternalError,
                ErrorCategory::Internal,
                format!("Theme with id '{id}' was not found in catalog."),
            ))
        }
    })
    .await
    .map_err(|e| AppError::internal(format!("Failed joining theme_get_tokens task: {e}")))?
}

/// Opens the user themes directory in the native file explorer.
#[tauri::command]
pub fn theme_open_folder(paths: State<'_, AppPaths>) -> Result<(), AppError> {
    let dir = paths.user_themes_dir();
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| {
            AppError::new(
                ErrorCode::IoError,
                ErrorCategory::Storage,
                format!("Failed to create user themes directory: {e}"),
            )
        })?;
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&dir)
            .spawn()
            .map_err(|e| {
                AppError::new(
                    ErrorCode::InternalError,
                    ErrorCategory::Internal,
                    format!("Failed to open file explorer: {e}"),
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
                    ErrorCode::InternalError,
                    ErrorCategory::Internal,
                    format!("Failed to open file manager: {e}"),
                )
            })?;
    }

    Ok(())
}

/// Returns the starter custom theme JSON template.
#[tauri::command]
pub fn theme_get_template() -> Result<String, AppError> {
    Ok(template::generate_starter_theme_template())
}

/// Opens a native Save As dialog and writes the starter custom theme JSON template.
#[tauri::command]
pub async fn theme_save_template_file() -> Result<Option<String>, AppError> {
    let dialog = rfd::AsyncFileDialog::new()
        .set_title("Save LocOps Theme Template")
        .set_file_name("locops-theme-template.json")
        .add_filter("JSON", &["json"]);
    let Some(file) = dialog.save_file().await else {
        return Ok(None);
    };
    let path = file.path().to_path_buf();
    let content = template::generate_starter_theme_template();
    tauri::async_runtime::spawn_blocking(move || std::fs::write(&path, content).map(|()| path))
        .await
        .map_err(|e| AppError::internal(format!("Theme template save task failed: {e}")))?
        .map(|p| Some(p.to_string_lossy().to_string()))
        .map_err(|e| {
            AppError::new(
                ErrorCode::IoError,
                ErrorCategory::Platform,
                format!("Failed to save theme template file: {e}"),
            )
        })
}

/// Validates and saves a new user theme JSON into the user themes directory.
pub fn handle_save_user_theme(
    json_content: &str,
    paths: &AppPaths,
) -> Result<ThemeSummary, AppError> {
    let bytes = json_content.as_bytes();
    let pack = validate_theme_file_content(bytes, None).map_err(|(code, msg)| {
        AppError::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Validation,
            format!("{code}: {msg}"),
        )
    })?;

    // Verify it doesn't shadow built-in IDs
    for builtin in presets::get_builtin_presets() {
        if builtin.metadata.id == pack.metadata.id {
            return Err(AppError::new(
                ErrorCode::ValidationFailed,
                ErrorCategory::Validation,
                format!(
                    "Theme ID '{}' matches a built-in preset and cannot be overwritten.",
                    pack.metadata.id
                ),
            ));
        }
    }

    let dir = paths.user_themes_dir();
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| {
            AppError::new(
                ErrorCode::IoError,
                ErrorCategory::Storage,
                format!("Failed to create themes directory: {e}"),
            )
        })?;
    }

    let file_path = dir.join(format!("{}.json", pack.metadata.id));
    if let Ok(meta) = fs::symlink_metadata(&file_path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(
                "Refusing to overwrite symlinked theme file",
            ));
        }
    }

    fs::write(&file_path, json_content).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Storage,
            format!("Failed to save theme file: {e}"),
        )
    })?;

    Ok(extract_theme_summary(&pack, false))
}

/// Validates and deletes a custom user theme JSON file from the user themes directory.
pub fn handle_delete_user_theme(id: &str, paths: &AppPaths) -> Result<(), AppError> {
    if !validator::is_valid_theme_id(id) {
        return Err(AppError::validation(format!(
            "Invalid theme ID '{id}': must be lowercase alphanumeric with hyphens (kebab-case)."
        )));
    }

    // Prevent deletion of built-ins
    for builtin in presets::get_builtin_presets() {
        if builtin.metadata.id == id {
            return Err(AppError::new(
                ErrorCode::ValidationFailed,
                ErrorCategory::Validation,
                "Built-in presets cannot be deleted.".to_string(),
            ));
        }
    }

    let dir = paths.user_themes_dir();
    let file_path = dir.join(format!("{id}.json"));
    let meta = match fs::symlink_metadata(&file_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(AppError::new(
                ErrorCode::IoError,
                ErrorCategory::Storage,
                format!("Failed to inspect theme file: {e}"),
            ));
        }
    };

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::validation(
            "Refusing to delete symlink or non-regular theme file",
        ));
    }

    let canon_dir = dir.canonicalize().map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Storage,
            format!("Failed to resolve themes directory: {e}"),
        )
    })?;
    let canon_file = file_path.canonicalize().map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Storage,
            format!("Failed to resolve theme file path: {e}"),
        )
    })?;

    if !canon_file.starts_with(&canon_dir) || canon_file.parent() != Some(canon_dir.as_path()) {
        return Err(AppError::validation(
            "Theme path escapes the user themes directory",
        ));
    }

    fs::remove_file(&canon_file).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Storage,
            format!("Failed to delete theme file: {e}"),
        )
    })?;

    Ok(())
}

/// Validates and saves a new user theme JSON into the user themes directory.
#[tauri::command]
pub fn theme_save_user_theme(
    json_content: String,
    paths: State<'_, AppPaths>,
) -> Result<ThemeSummary, AppError> {
    handle_save_user_theme(&json_content, &paths)
}

/// Deletes a custom user theme JSON file from the user themes directory.
#[tauri::command]
pub fn theme_delete_user_theme(id: String, paths: State<'_, AppPaths>) -> Result<(), AppError> {
    handle_delete_user_theme(&id, &paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_all_builtin_presets_are_valid() {
        let presets = presets::get_builtin_presets();
        assert_eq!(presets.len(), 21);
        assert_eq!(presets[0].metadata.id, DEFAULT_THEME_ID);
        assert_eq!(presets[1].metadata.id, "locops-graphite");
        assert_eq!(presets[1].metadata.name, "Graphite");

        for preset in presets {
            assert!(
                validator::validate_theme_pack(preset, None).is_ok(),
                "Preset '{}' failed validation",
                preset.metadata.id
            );
            assert!(
                preset.appearance.colors.contains_key("bg-canvas"),
                "Preset '{}' missing bg-canvas",
                preset.metadata.id
            );
            assert!(
                preset.appearance.colors.contains_key("fg-primary"),
                "Preset '{}' missing fg-primary",
                preset.metadata.id
            );
            assert!(
                preset.appearance.colors.contains_key("accent-primary"),
                "Preset '{}' missing accent-primary",
                preset.metadata.id
            );
        }
    }

    #[test]
    fn test_template_generation_valid() {
        let tmpl = template::generate_starter_theme_template();
        let result = validator::validate_theme_file_content(tmpl.as_bytes(), None);
        assert!(result.is_ok(), "Generated template must pass validation");
    }

    #[test]
    fn test_validator_rejects_malicious_css_values() {
        let malicious_json = r##"{
            "schemaVersion": 1,
            "id": "hack",
            "name": "Hack Theme",
            "mode": "dark",
            "appearance": {
                "colors": {
                    "bg-canvas": "red; background-image: url('https://evil.com/leak');"
                }
            }
        }"##;

        let result = validator::validate_theme_file_content(malicious_json.as_bytes(), None);
        assert!(result.is_err());
        let (code, msg) = result.unwrap_err();
        assert_eq!(code, "UNSAFE_COLOR_VALUE");
        assert!(msg.contains("invalid or unsafe"));
    }

    #[test]
    fn test_validator_rejects_unallowlisted_token() {
        let bad_token_json = r##"{
            "schemaVersion": 1,
            "id": "bad-token",
            "name": "Bad Token Theme",
            "mode": "dark",
            "appearance": {
                "colors": {
                    "cursor": "pointer"
                }
            }
        }"##;

        let result = validator::validate_theme_file_content(bad_token_json.as_bytes(), None);
        assert!(result.is_err());
        let (code, _) = result.unwrap_err();
        assert_eq!(code, "UNALLOWLISTED_TOKEN");
    }

    #[test]
    fn test_validator_rejects_oversized_file() {
        let huge_bytes = vec![b'a'; (validator::MAX_THEME_FILE_SIZE + 1) as usize];
        let result = validator::validate_theme_file_content(&huge_bytes, None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().0, "FILE_TOO_LARGE");
    }

    #[test]
    fn test_scanner_with_valid_and_shadowing_files() {
        let dir = tempdir().unwrap();
        let themes_dir = dir.path().join("themes");
        fs::create_dir_all(&themes_dir).unwrap();

        // 1. Add valid custom theme
        let custom_json = r##"{
            "schemaVersion": 1,
            "id": "my-theme",
            "name": "My Custom Theme",
            "mode": "dark",
            "appearance": {
                "colors": {
                    "bg-canvas": "#101010",
                    "bg-surface": "#202020",
                    "accent-primary": "#00ffcc"
                }
            }
        }"##;
        fs::write(themes_dir.join("my-theme.json"), custom_json).unwrap();

        // 2. Add theme trying to shadow built-in "nord"
        let shadow_json = r##"{
            "schemaVersion": 1,
            "id": "nord",
            "name": "Fake Nord",
            "mode": "dark",
            "appearance": {
                "colors": {
                    "bg-canvas": "#000000"
                }
            }
        }"##;
        fs::write(themes_dir.join("nord.json"), shadow_json).unwrap();

        let scanned = scanner::build_theme_catalog(&themes_dir, "my-theme");
        assert_eq!(scanned.catalog.active_theme_id, "my-theme");
        // 21 builtins + 1 custom = 22
        assert_eq!(scanned.catalog.themes.len(), 22);

        let fallback_scanned = scanner::build_theme_catalog(&themes_dir, "missing-theme");
        assert_eq!(fallback_scanned.catalog.active_theme_id, DEFAULT_THEME_ID);

        // Verify shadowing diagnostic was generated
        assert_eq!(scanned.catalog.diagnostics.len(), 1);
        assert_eq!(
            scanned.catalog.diagnostics[0].error_code,
            "CANNOT_SHADOW_BUILTIN"
        );
    }

    #[test]
    fn test_save_and_delete_user_theme_and_reject_traversal() {
        let dir = tempdir().unwrap();
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            config_dir: dir.path().join("config"),
            log_dir: dir.path().join("logs"),
            cache_dir: dir.path().join("cache"),
            resource_dir: dir.path().join("bundle"),
        };
        fs::create_dir_all(&paths.config_dir).unwrap();
        let outside_settings = paths.settings_path();
        fs::write(&outside_settings, r#"{"schemaVersion":2}"#).unwrap();

        let valid_json = r##"{
            "schemaVersion": 1,
            "id": "custom-ocean",
            "name": "Custom Ocean",
            "mode": "dark",
            "appearance": {
                "colors": {
                    "bg-canvas": "#0f172a",
                    "bg-surface": "#1e293b",
                    "accent-primary": "#38bdf8"
                }
            }
        }"##;
        let saved = handle_save_user_theme(valid_json, &paths).expect("save custom theme");
        assert_eq!(saved.id, "custom-ocean");
        assert!(paths.user_themes_dir().join("custom-ocean.json").exists());

        // Built-in shadowing & malformed JSON rejected
        let shadow_json = valid_json.replace("custom-ocean", "nord");
        assert!(handle_save_user_theme(&shadow_json, &paths).is_err());
        assert!(handle_save_user_theme("{not valid json", &paths).is_err());

        // Path traversal / invalid IDs rejected and outside file stays untouched
        for bad_id in [
            "../settings",
            "../../config/settings",
            "..\\..\\config\\settings",
            "../escape",
            "",
            "-bad",
            "bad-",
            "BadUpper",
        ] {
            assert!(
                handle_delete_user_theme(bad_id, &paths).is_err(),
                "expected traversal/invalid ID '{bad_id}' to fail"
            );
        }
        assert!(
            outside_settings.exists(),
            "outside settings.json must remain intact"
        );

        // Built-in preset cannot be deleted
        assert!(handle_delete_user_theme("nord", &paths).is_err());

        // Valid custom theme deletes cleanly
        handle_delete_user_theme("custom-ocean", &paths).expect("delete valid custom theme");
        assert!(!paths.user_themes_dir().join("custom-ocean.json").exists());
    }

    #[test]
    fn test_optional_localized_descriptions_validation_and_summary() {
        let without_localized = r##"{
            "schemaVersion": 1,
            "id": "plain-custom",
            "name": "Plain Custom",
            "mode": "dark",
            "description": "Plain description only",
            "appearance": { "colors": { "bg-canvas": "#090913" } }
        }"##;
        let pack_plain = validator::validate_theme_file_content(without_localized.as_bytes(), None)
            .expect("custom theme without localized descriptions must succeed");
        let summary_plain = validator::extract_theme_summary(&pack_plain, false);
        assert_eq!(summary_plain.descriptions, None);

        let with_localized = r##"{
            "schemaVersion": 1,
            "id": "polyglot-custom",
            "name": "Polyglot Custom",
            "mode": "dark",
            "description": "Fallback EN",
            "descriptions": { "en-US": "English desc", "ru-RU": "Русское описание" },
            "appearance": { "colors": { "bg-canvas": "#090913" } }
        }"##;
        let pack_loc = validator::validate_theme_file_content(with_localized.as_bytes(), None)
            .expect("custom theme with valid localized descriptions must succeed");
        let summary_loc = validator::extract_theme_summary(&pack_loc, false);
        let map = summary_loc.descriptions.expect("descriptions preserved");
        assert_eq!(
            map.get("ru-RU").map(String::as_str),
            Some("Русское описание")
        );

        let bad_html = r##"{
            "schemaVersion": 1,
            "id": "bad-desc",
            "name": "Bad Desc",
            "mode": "dark",
            "descriptions": { "en-US": "<script>alert(1)</script>" },
            "appearance": { "colors": { "bg-canvas": "#090913" } }
        }"##;
        let err = validator::validate_theme_file_content(bad_html.as_bytes(), None).unwrap_err();
        assert_eq!(err.0, "INVALID_LOCALIZED_DESCRIPTIONS");

        let bad_locale = r##"{
            "schemaVersion": 1,
            "id": "bad-loc",
            "name": "Bad Loc",
            "mode": "dark",
            "descriptions": { "../en": "Escape" },
            "appearance": { "colors": { "bg-canvas": "#090913" } }
        }"##;
        let err2 = validator::validate_theme_file_content(bad_locale.as_bytes(), None).unwrap_err();
        assert_eq!(err2.0, "INVALID_LOCALIZED_DESCRIPTIONS");
    }
}
