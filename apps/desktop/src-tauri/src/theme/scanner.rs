//! On-demand discovery and catalog aggregation for built-in and user-provided themes.

use super::model::{ThemeCatalog, ThemeDiagnostic, ThemePack, ThemeSummary};
use super::presets::get_builtin_presets;
use super::validator::{extract_theme_summary, validate_theme_file_content};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

const MAX_THEME_FILE_BYTES: u64 = 512 * 1024;
const MAX_USER_THEME_FILES: usize = 128;

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn read_bounded_theme_file(path: &Path) -> Result<Vec<u8>, (String, String)> {
    if is_reparse_or_symlink(path) {
        return Err((
            "SYMLINK_NOT_ALLOWED".to_string(),
            "Symlinks and reparse points are not permitted in the themes directory.".to_string(),
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            "IO_ERROR".to_string(),
            format!("Failed to inspect theme file: {e}"),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            "NOT_A_FILE".to_string(),
            "Theme entry is not a regular file.".to_string(),
        ));
    }
    let file = File::open(path).map_err(|e| {
        (
            "IO_ERROR".to_string(),
            format!("Failed to open theme file: {e}"),
        )
    })?;
    let mut buf = Vec::new();
    file.take(MAX_THEME_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            (
                "IO_ERROR".to_string(),
                format!("Failed to read theme file: {e}"),
            )
        })?;
    if (buf.len() as u64) > MAX_THEME_FILE_BYTES {
        return Err((
            "FILE_TOO_LARGE".to_string(),
            format!(
                "Theme file exceeds maximum allowed size of {} KiB.",
                MAX_THEME_FILE_BYTES / 1024
            ),
        ));
    }
    Ok(buf)
}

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
        let summary = extract_theme_summary(preset, true);
        builtin_ids.insert(preset.metadata.id.clone());
        all_packs.insert(preset.metadata.id.clone(), preset.clone());
        themes.push(summary);
    }

    // 2. Scan user themes directory if present or create it
    if !user_themes_dir.exists() {
        let _ = fs::create_dir_all(user_themes_dir);
    }

    if is_reparse_or_symlink(user_themes_dir) {
        diagnostics.push(ThemeDiagnostic {
            file_name: user_themes_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("themes")
                .to_string(),
            error_code: "THEME_DIR_SYMLINK".to_string(),
            message: "User themes directory cannot be a symlink or reparse point.".to_string(),
        });
    } else if let Ok(entries) = fs::read_dir(user_themes_dir) {
        let mut user_theme_count = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if is_reparse_or_symlink(&path)
                && path.extension().and_then(|s| s.to_str()) == Some("json")
            {
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown.json")
                    .to_string();
                diagnostics.push(ThemeDiagnostic {
                    file_name,
                    error_code: "SYMLINK_NOT_ALLOWED".to_string(),
                    message:
                        "Symlinks and reparse points are not permitted in the themes directory."
                            .to_string(),
                });
                continue;
            }
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
                user_theme_count += 1;
                if user_theme_count > MAX_USER_THEME_FILES {
                    diagnostics.push(ThemeDiagnostic {
                        file_name: "*".to_string(),
                        error_code: "MAX_THEMES_EXCEEDED".to_string(),
                        message: format!(
                            "User theme scan limit ({MAX_USER_THEME_FILES} files) exceeded; remaining files skipped."
                        ),
                    });
                    break;
                }
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown.json")
                    .to_string();

                match read_bounded_theme_file(&path) {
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
                    Err((code, msg)) => {
                        diagnostics.push(ThemeDiagnostic {
                            file_name,
                            error_code: code,
                            message: msg,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_theme_scanner_rejects_oversized_file_and_caps_count() {
        let dir = tempfile::tempdir().unwrap();
        let big_file = dir.path().join("huge.json");
        let payload = vec![b' '; (MAX_THEME_FILE_BYTES as usize) + 64];
        std::fs::write(&big_file, payload).unwrap();

        let catalog = build_theme_catalog(dir.path(), super::super::DEFAULT_THEME_ID);
        assert!(
            catalog
                .catalog
                .diagnostics
                .iter()
                .any(|d| d.file_name == "huge.json" && d.error_code == "FILE_TOO_LARGE"),
            "expected FILE_TOO_LARGE diagnostic, got: {:?}",
            catalog.catalog.diagnostics
        );

        let dir2 = tempfile::tempdir().unwrap();
        for i in 0..=MAX_USER_THEME_FILES {
            std::fs::write(dir2.path().join(format!("t_{i:03}.json")), b"{}").unwrap();
        }
        let catalog2 = build_theme_catalog(dir2.path(), super::super::DEFAULT_THEME_ID);
        assert!(
            catalog2
                .catalog
                .diagnostics
                .iter()
                .any(|d| d.error_code == "MAX_THEMES_EXCEEDED"),
            "expected MAX_THEMES_EXCEEDED diagnostic"
        );
    }
}
