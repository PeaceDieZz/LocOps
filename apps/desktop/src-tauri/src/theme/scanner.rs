//! On-demand discovery and catalog aggregation for built-in and user-provided themes.

use super::model::{ThemeCatalog, ThemeDiagnostic, ThemePack, ThemeSummary};
use super::presets::get_builtin_presets;
use super::validator::{extract_theme_summary, validate_theme_file_content};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// Result of scanning the theme catalog: catalog summary for UI and full packs for lookup.
pub struct ScannedCatalog {
    pub catalog: ThemeCatalog,
    pub all_packs: HashMap<String, ThemePack>,
}

/// Scans the user themes directory, validates any discovered JSON files, and merges them
/// with the 21 built-in presets without background file system watchers (ADR-0007, ADR-0008).
pub fn build_theme_catalog(user_themes_dir: &Path, active_theme_id: &str) -> ScannedCatalog {
    let mut themes: Vec<ThemeSummary> = Vec::new();
    let mut diagnostics: Vec<ThemeDiagnostic> = Vec::new();
    let mut all_packs: HashMap<String, ThemePack> = HashMap::new();
    let mut builtin_ids: HashSet<String> = HashSet::new();

    // 1. Load built-in presets
    for preset in get_builtin_presets() {
        let summary = extract_theme_summary(&preset, true);
        builtin_ids.insert(preset.metadata.id.clone());
        all_packs.insert(preset.metadata.id.clone(), preset);
        themes.push(summary);
    }

    // 2. Scan user themes directory if present or create it
    if !user_themes_dir.exists() {
        let _ = fs::create_dir_all(user_themes_dir);
    }

    if let Ok(entries) = fs::read_dir(user_themes_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown.json")
                    .to_string();

                match fs::read(&path) {
                    Ok(bytes) => match validate_theme_file_content(&bytes, Some(&path)) {
                        Ok(pack) => {
                            let id = pack.metadata.id.clone();
                            if builtin_ids.contains(&id) {
                                diagnostics.push(ThemeDiagnostic {
                                        file_name,
                                        error_code: "CANNOT_SHADOW_BUILTIN".to_string(),
                                        message: format!(
                                            "User theme ID '{id}' shadows a built-in preset. Please choose a unique theme id."
                                        ),
                                    });
                            } else {
                                let summary = extract_theme_summary(&pack, false);
                                all_packs.insert(id, pack);
                                themes.push(summary);
                            }
                        }
                        Err((code, msg)) => {
                            diagnostics.push(ThemeDiagnostic {
                                file_name,
                                error_code: code,
                                message: msg,
                            });
                        }
                    },
                    Err(e) => {
                        diagnostics.push(ThemeDiagnostic {
                            file_name,
                            error_code: "IO_ERROR".to_string(),
                            message: format!("Failed to read theme file: {e}"),
                        });
                    }
                }
            }
        }
    }

    // 3. Fallback check: verify active theme exists, otherwise fallback to DEFAULT_THEME_ID
    let verified_active = if all_packs.contains_key(active_theme_id) {
        active_theme_id.to_string()
    } else {
        super::DEFAULT_THEME_ID.to_string()
    };

    ScannedCatalog {
        catalog: ThemeCatalog {
            active_theme_id: verified_active,
            themes,
            diagnostics,
        },
        all_packs,
    }
}
