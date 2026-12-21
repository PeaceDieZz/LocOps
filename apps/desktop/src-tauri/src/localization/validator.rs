//! Security boundary, schema validation, and path confinement for external locale packs.

use super::pack::{extract_region_from_tag, LocalePack};
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

/// Maximum allowed file size for external locale pack JSON (512 KB).
pub const MAX_LOCALE_FILE_SIZE_BYTES: u64 = 512 * 1024;

static BCP47_REGEX: OnceLock<Regex> = OnceLock::new();

fn get_bcp47_regex() -> &'static Regex {
    BCP47_REGEX.get_or_init(|| {
        Regex::new(r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$")
            .expect("valid regex for BCP 47 language tags")
    })
}

/// Validates that a string adheres to canonical BCP 47 syntax (e.g. "en-US", "ru-RU", "de").
#[must_use]
pub fn is_valid_bcp47_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 35 && get_bcp47_regex().is_match(tag)
}

/// Safely validates, parses, and verifies an external JSON locale pack file.
///
/// # Errors
/// Returns AppError with ErrorCode::InvalidLocalePack or ValidationFailed
/// if the file is oversized, invalid UTF-8, malformed JSON, schema-incompatible,
/// or attempts path traversal outside ase_dir.
pub fn validate_locale_file(base_dir: &Path, file_path: &Path) -> Result<LocalePack, AppError> {
    if !file_path.exists() {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Locale file does not exist: {}", file_path.display()),
        ));
    }

    if !file_path.is_file() {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Target path is a directory or special file, expected regular JSON file",
        ));
    }

    // Extension check
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    if !ext.eq_ignore_ascii_case("json") {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Locale pack must have a .json file extension",
        ));
    }

    // Path traversal check
    let canonical_base = fs::canonicalize(base_dir).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Platform,
            format!("Failed to resolve base locales directory: {e}"),
        )
    })?;

    let canonical_file = fs::canonicalize(file_path).map_err(|e| {
        AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Failed to resolve canonical path for locale file: {e}"),
        )
    })?;

    if !canonical_file.starts_with(&canonical_base) {
        return Err(AppError::new(
            ErrorCode::PermissionDenied,
            ErrorCategory::Validation,
            "Path traversal detected: locale file resides outside approved directory",
        ));
    }

    // Ensure the file is a direct child of base_dir (no nested subdirectories)
    if canonical_file.parent() != Some(canonical_base.as_path()) {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Locale packs must reside directly in the locales root, subdirectories are not scanned",
        ));
    }

    // Size check (max 512 KB)
    let meta = fs::metadata(&canonical_file).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Platform,
            format!("Failed to read metadata for locale file: {e}"),
        )
    })?;

    if meta.len() > MAX_LOCALE_FILE_SIZE_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!(
                "Locale file size ({} bytes) exceeds maximum limit of {} bytes",
                meta.len(),
                MAX_LOCALE_FILE_SIZE_BYTES
            ),
        ));
    }

    // Content read (UTF-8 enforcement)
    let content = fs::read_to_string(&canonical_file).map_err(|e| {
        AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Locale file is not valid UTF-8 text: {e}"),
        )
    })?;

    // Parse JSON
    let mut pack: LocalePack = serde_json::from_str(&content).map_err(|e| {
        AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Failed to parse locale JSON: {e}"),
        )
    })?;

    // Schema version
    if pack.metadata.schema_version != 1 {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!(
                "Unsupported schemaVersion: {}. Only schemaVersion 1 is supported.",
                pack.metadata.schema_version
            ),
        ));
    }

    // BCP 47 Tag validation
    if !is_valid_bcp47_tag(&pack.metadata.tag) {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!("Invalid BCP 47 locale tag: '{}'", pack.metadata.tag),
        ));
    }

    // File stem must match tag
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !stem.eq_ignore_ascii_case(&pack.metadata.tag) {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!(
                "Filename stem '{}' does not match internal locale tag '{}'",
                stem, pack.metadata.tag
            ),
        ));
    }

    // Non-empty human names
    if pack.metadata.native_name.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Metadata 'nativeName' cannot be empty",
        ));
    }

    if pack.metadata.english_name.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Metadata 'englishName' cannot be empty",
        ));
    }

    // Direction must be "ltr" or "rtl"
    let dir = pack.metadata.direction.to_ascii_lowercase();
    if dir != "ltr" && dir != "rtl" {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            format!(
                "Invalid text direction: '{}', must be 'ltr' or 'rtl'",
                pack.metadata.direction
            ),
        ));
    }

    // Optional ISO 3166-1 alpha-2 flag code validation + BCP 47 region fallback
    pack.metadata.flag = match pack.metadata.flag.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            if raw.len() == 2 && raw.chars().all(|c| c.is_ascii_alphabetic()) {
                Some(raw.to_ascii_uppercase())
            } else {
                return Err(AppError::new(
                    ErrorCode::InvalidLocalePack,
                    ErrorCategory::Validation,
                    format!(
                        "Invalid flag code '{raw}': expected a 2-letter ISO country code (e.g. 'DE', 'US')"
                    ),
                ));
            }
        }
        _ => extract_region_from_tag(&pack.metadata.tag),
    };

    // Messages dictionary must not be empty
    if pack.messages.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidLocalePack,
            ErrorCategory::Validation,
            "Locale pack contains no messages",
        ));
    }

    Ok(pack)
}
