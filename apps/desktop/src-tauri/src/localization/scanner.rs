//! On-demand discovery and catalog aggregation for user locale packs.

use super::pack::{LocaleCatalog, LocaleDiagnostic, LocalePack, LocaleSummary};
use super::template::CANONICAL_MESSAGES;
use super::validator::{is_valid_bcp47_tag, validate_locale_file};
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Built-in locales packaged with LocOps: `(tag, nativeName, englishName, direction, flagCode)`.
pub const BUILTIN_LOCALES: &[(&str, &str, &str, &str, &str)] = &[
    ("ru-RU", "Русский", "Russian", "ltr", "RU"),
    ("en-US", "English", "English", "ltr", "US"),
];

/// Scans the user locale pack directory and returns the aggregated locale catalog.
///
/// In accordance with ADR-0007, this scan executes strictly on-demand (startup,
/// opening localization settings, or explicit refresh). No background watcher is used.
#[must_use]
pub fn scan_locale_catalog(user_locales_dir: &Path) -> LocaleCatalog {
    let canonical_keys: HashSet<&str> = CANONICAL_MESSAGES.iter().map(|(k, _)| *k).collect();
    let total_reference_keys = canonical_keys.len();

    let mut summaries = Vec::new();
    let mut diagnostics = Vec::new();

    // 1. Built-in locales are always present and 100% complete
    for (tag, native, english, dir, flag) in BUILTIN_LOCALES {
        summaries.push(LocaleSummary {
            tag: (*tag).to_string(),
            native_name: (*native).to_string(),
            english_name: (*english).to_string(),
            direction: (*dir).to_string(),
            flag: Some((*flag).to_string()),
            is_builtin: true,
            completeness_pct: 100.0,
            total_keys: total_reference_keys,
            missing_keys_count: 0,
        });
    }

    // 2. Ensure user directory exists or create it safely
    if !user_locales_dir.exists() {
        let _ = fs::create_dir_all(user_locales_dir);
    }

    // 3. Scan directory entries
    if let Ok(entries) = fs::read_dir(user_locales_dir) {
        let mut sorted_entries = Vec::new();
        for entry in entries.flatten() {
            sorted_entries.push(entry);
        }
        sorted_entries.sort_by_key(|e| e.file_name());

        for entry in sorted_entries {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();

            // Ignore non-json files (e.g. .DS_Store, README.txt)
            if !file_name.ends_with(".json") {
                continue;
            }

            // Ignore template starter files if user kept default name
            if file_name.eq_ignore_ascii_case("locale-template.json")
                || file_name.eq_ignore_ascii_case("template.json")
            {
                continue;
            }

            match validate_locale_file(user_locales_dir, &path) {
                Ok(pack) => {
                    // Check duplicate / built-in override
                    let is_builtin_conflict = BUILTIN_LOCALES
                        .iter()
                        .any(|(t, _, _, _, _)| *t == pack.metadata.tag);

                    if is_builtin_conflict {
                        diagnostics.push(LocaleDiagnostic {
                            file_name,
                            error_code: "BUILTIN_OVERRIDE_REJECTED".to_string(),
                            message: format!(
                                "Locale '{}' is a protected built-in language and cannot be overridden by external pack.",
                                pack.metadata.tag
                            ),
                        });
                        continue;
                    }

                    // Check duplicate user tag in current scan
                    if summaries
                        .iter()
                        .any(|s| s.tag.eq_ignore_ascii_case(&pack.metadata.tag))
                    {
                        diagnostics.push(LocaleDiagnostic {
                            file_name,
                            error_code: "DUPLICATE_LOCALE_TAG".to_string(),
                            message: format!(
                                "Duplicate locale tag '{}' already registered by another pack.",
                                pack.metadata.tag
                            ),
                        });
                        continue;
                    }

                    // Calculate translation completeness
                    let translated_count = pack
                        .messages
                        .iter()
                        .filter(|(k, v)| {
                            canonical_keys.contains(k.as_str()) && !v.trim().is_empty()
                        })
                        .count();

                    let completeness_pct = if total_reference_keys == 0 {
                        100.0
                    } else {
                        ((translated_count as f32 / total_reference_keys as f32) * 1000.0).round()
                            / 10.0
                    };

                    let missing = total_reference_keys.saturating_sub(translated_count);

                    summaries.push(LocaleSummary {
                        tag: pack.metadata.tag,
                        native_name: pack.metadata.native_name,
                        english_name: pack.metadata.english_name,
                        direction: pack.metadata.direction,
                        flag: pack.metadata.flag,
                        is_builtin: false,
                        completeness_pct,
                        total_keys: total_reference_keys,
                        missing_keys_count: missing,
                    });
                }
                Err(err) => {
                    diagnostics.push(LocaleDiagnostic {
                        file_name,
                        error_code: format!("{:?}", err.code),
                        message: err.message,
                    });
                }
            }
        }
    }

    LocaleCatalog {
        locales: summaries,
        diagnostics,
        user_locales_dir: user_locales_dir.display().to_string(),
    }
}

/// Reads and validates a specific external locale pack by tag.
///
/// # Errors
/// Returns `AppError` if the tag is invalid, the file does not exist,
/// or validation fails.
pub fn read_locale_pack(user_locales_dir: &Path, tag: &str) -> Result<LocalePack, AppError> {
    if !is_valid_bcp47_tag(tag) {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Invalid BCP 47 locale tag: '{tag}'"),
        ));
    }

    let file_path = user_locales_dir.join(format!("{tag}.json"));
    validate_locale_file(user_locales_dir, &file_path)
}
