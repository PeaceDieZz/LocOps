//! Strict security and schema validation for data-driven theme JSON files (ADR-0008, THEME_SCHEMA.md).

use super::model::{ThemePack, ThemePreviewColors, ThemeSummary};
use std::collections::HashSet;
use std::path::Path;

/// Maximum allowed theme file size (256 KB).
pub const MAX_THEME_FILE_SIZE: u64 = 256 * 1024;

/// Known allowlisted semantic color tokens that themes are allowed to define.
pub const ALLOWED_COLOR_TOKENS: &[&str] = &[
    // Surfaces & Backgrounds
    "bg-canvas",
    "bg-primary",
    "bg-surface",
    "bg-surface-hover",
    "bg-surface-elevated",
    "bg-surface-active",
    // Foregrounds & Typography
    "fg-primary",
    "fg-secondary",
    "fg-muted",
    "fg-inverse",
    // Borders & Dividers
    "border-subtle",
    "border-default",
    "border-hover",
    "border-focus",
    // Brand & Accent
    "accent-primary",
    "accent-hover",
    "accent-active",
    "accent-subtle",
    "accent-text",
    // Semantic Status: Success
    "status-success-fg",
    "status-success-bg",
    "status-success-border",
    // Semantic Status: Warning
    "status-warning-fg",
    "status-warning-bg",
    "status-warning-border",
    // Semantic Status: Danger / Error
    "status-danger-fg",
    "status-danger-bg",
    "status-danger-border",
    // Semantic Status: Info
    "status-info-fg",
    "status-info-bg",
    "status-info-border",
    // Semantic Status: Neutral
    "status-neutral-fg",
    "status-neutral-bg",
    "status-neutral-border",
];

/// Known allowlisted radius tokens.
pub const ALLOWED_RADIUS_TOKENS: &[&str] = &[
    "radius-xs",
    "radius-sm",
    "radius-md",
    "radius-lg",
    "radius-full",
];

/// Validates that a string is a safe CSS color representation (HEX, RGB, RGBA, HSL, HSLA).
/// Strictly forbids any executable code, CSS injection attempts, or punctuation escapes.
#[must_use]
pub fn is_safe_color_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }

    // Check for dangerous substrings
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("<style")
        || lower.contains("javascript:")
        || lower.contains("url(")
        || lower.contains("@import")
        || lower.contains(';')
        || lower.contains('{')
        || lower.contains('}')
        || lower.contains("/*")
        || lower.contains("*/")
        || lower.contains('\"')
        || lower.contains('\'')
        || lower.contains('\\')
    {
        return false;
    }

    // Hex colors: #rgb, #rgba, #rrggbb, #rrggbbaa
    if let Some(hex) = trimmed.strip_prefix('#') {
        let len = hex.len();
        if len == 3 || len == 4 || len == 6 || len == 8 {
            return hex.chars().all(|c| c.is_ascii_hexdigit());
        }
        return false;
    }

    // Function-style: rgb(...), rgba(...), hsl(...), hsla(...)
    let is_fn_color = (lower.starts_with("rgb(")
        || lower.starts_with("rgba(")
        || lower.starts_with("hsl(")
        || lower.starts_with("hsla("))
        && lower.ends_with(')');

    if is_fn_color {
        let Some(open_idx) = lower.find('(') else {
            return false;
        };
        let inner = &lower[open_idx + 1..lower.len() - 1];
        // Inner characters must only be digits, commas, periods, spaces, percent signs, or slashes (modern CSS)
        return inner.chars().all(|c| {
            c.is_ascii_digit() || c == ',' || c == '.' || c == ' ' || c == '%' || c == '/'
        });
    }

    false
}

/// Validates that a string is a safe CSS radius/dimension value (e.g. "4px", "8px", "9999px", "0.5rem").
#[must_use]
pub fn is_safe_dimension_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 24 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains(';')
        || lower.contains('{')
        || lower.contains('}')
        || lower.contains("url")
        || lower.contains("/*")
    {
        return false;
    }

    // Must end with px, rem, em, % or be 0
    if lower == "0" {
        return true;
    }

    let valid_suffix = lower.ends_with("px")
        || lower.ends_with("rem")
        || lower.ends_with("em")
        || lower.ends_with('%');

    if !valid_suffix {
        return false;
    }

    let num_part = lower
        .trim_end_matches("px")
        .trim_end_matches("rem")
        .trim_end_matches("em")
        .trim_end_matches('%');

    num_part.parse::<f32>().is_ok()
}

/// Checks whether a localized description locale key looks like a safe BCP 47 tag.
#[must_use]
pub fn is_valid_locale_tag_key(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 32
        && !tag.starts_with('-')
        && !tag.ends_with('-')
        && !tag.contains("--")
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Checks whether a theme description text is bounded and free of control chars or markup.
#[must_use]
pub fn is_safe_description_text(text: &str) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= 512
        && !trimmed.contains('<')
        && !trimmed.contains('>')
        && !trimmed.chars().any(char::is_control)
}

/// Checks whether `id` is a valid lowercase kebab-case theme identifier.
#[must_use]
pub fn is_valid_theme_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Validates a parsed ThemePack for schema correctness, security invariants, and token allowlists.
pub fn validate_theme_pack(
    pack: &ThemePack,
    expected_id: Option<&str>,
) -> Result<(), (String, String)> {
    // 1. Schema version
    if pack.metadata.schema_version != 1 {
        return Err((
            "UNSUPPORTED_SCHEMA_VERSION".to_string(),
            format!(
                "Unsupported schemaVersion {}. LocOps Theme Engine currently supports version 1.",
                pack.metadata.schema_version
            ),
        ));
    }

    // 2. ID validation
    let id = pack.metadata.id.trim();
    if id.is_empty() {
        return Err((
            "INVALID_THEME_ID".to_string(),
            "Theme id cannot be empty.".to_string(),
        ));
    }

    if !is_valid_theme_id(id) {
        return Err((
            "INVALID_THEME_ID".to_string(),
            format!("Theme id '{id}' must be lowercase alphanumeric with hyphens (kebab-case)."),
        ));
    }

    if let Some(expected) = expected_id {
        if id != expected {
            return Err((
                "ID_STEM_MISMATCH".to_string(),
                format!("Theme id '{id}' does not match file stem '{expected}'."),
            ));
        }
    }

    // 3. Name validation
    if pack.metadata.name.trim().is_empty() {
        return Err((
            "INVALID_THEME_NAME".to_string(),
            "Theme name cannot be empty.".to_string(),
        ));
    }

    // 4. Mode validation
    let mode = pack.metadata.mode.to_ascii_lowercase();
    if mode != "dark" && mode != "light" {
        return Err((
            "INVALID_THEME_MODE".to_string(),
            format!("Theme mode '{mode}' is invalid. Must be 'dark' or 'light'."),
        ));
    }

    // 4b. Description & optional localized descriptions validation
    if let Some(ref desc) = pack.metadata.description {
        if !desc.trim().is_empty() && !is_safe_description_text(desc) {
            return Err((
                "INVALID_THEME_DESCRIPTION".to_string(),
                "Theme description exceeds 512 characters or contains unsafe characters."
                    .to_string(),
            ));
        }
    }

    if let Some(ref localized) = pack.metadata.descriptions {
        if localized.len() > 32 {
            return Err((
                "INVALID_LOCALIZED_DESCRIPTIONS".to_string(),
                "Localized descriptions map cannot exceed 32 locale entries.".to_string(),
            ));
        }
        for (locale_key, text) in localized {
            if !is_valid_locale_tag_key(locale_key) {
                return Err((
                    "INVALID_LOCALIZED_DESCRIPTIONS".to_string(),
                    format!("Localized description key '{locale_key}' is not a valid BCP 47 tag."),
                ));
            }
            if !is_safe_description_text(text) {
                return Err((
                    "INVALID_LOCALIZED_DESCRIPTIONS".to_string(),
                    format!(
                        "Localized description for '{locale_key}' must be non-empty, <= 512 chars, and contain no control characters or HTML."
                    ),
                ));
            }
        }
    }

    // 5. Colors allowlist and values validation
    let allowed_color_set: HashSet<&str> = ALLOWED_COLOR_TOKENS.iter().copied().collect();
    for (key, val) in &pack.appearance.colors {
        if !allowed_color_set.contains(key.as_str()) {
            return Err((
                "UNALLOWLISTED_TOKEN".to_string(),
                format!("Color token '{key}' is not in the LocOps approved token allowlist."),
            ));
        }
        if !is_safe_color_value(val) {
            return Err((
                "UNSAFE_COLOR_VALUE".to_string(),
                format!(
                    "Color token '{key}' contains an invalid or unsafe color expression: '{val}'."
                ),
            ));
        }
    }

    // 6. Radii validation (if provided)
    if let Some(ref radii) = pack.appearance.radii {
        let allowed_radius_set: HashSet<&str> = ALLOWED_RADIUS_TOKENS.iter().copied().collect();
        for (key, val) in radii {
            if !allowed_radius_set.contains(key.as_str()) {
                return Err((
                    "UNALLOWLISTED_RADIUS_TOKEN".to_string(),
                    format!("Radius token '{key}' is not in the approved allowlist."),
                ));
            }
            if !is_safe_dimension_value(val) {
                return Err((
                    "UNSAFE_DIMENSION_VALUE".to_string(),
                    format!(
                        "Radius token '{key}' contains an invalid dimension expression: '{val}'."
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Validates raw theme JSON bytes from disk or input against size limits and schema.
pub fn validate_theme_file_content(
    bytes: &[u8],
    file_path: Option<&Path>,
) -> Result<ThemePack, (String, String)> {
    if bytes.len() as u64 > MAX_THEME_FILE_SIZE {
        return Err((
            "FILE_TOO_LARGE".to_string(),
            format!(
                "Theme file exceeds the 256 KB limit (actual: {} bytes).",
                bytes.len()
            ),
        ));
    }

    let expected_stem = file_path
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str());

    let pack: ThemePack = serde_json::from_slice(bytes).map_err(|e| {
        (
            "MALFORMED_JSON".to_string(),
            format!("Failed to parse theme JSON: {e}"),
        )
    })?;

    validate_theme_pack(&pack, expected_stem)?;
    Ok(pack)
}

/// Derives a clean `ThemeSummary` with preview colors from a validated `ThemePack`.
#[must_use]
pub fn extract_theme_summary(pack: &ThemePack, is_builtin: bool) -> ThemeSummary {
    let colors = &pack.appearance.colors;
    let is_dark = pack.metadata.mode == "dark";

    let preview = ThemePreviewColors {
        canvas: colors
            .get("bg-canvas")
            .cloned()
            .unwrap_or_else(|| if is_dark { "#090d13" } else { "#ebf0f4" }.to_string()),
        surface: colors
            .get("bg-surface")
            .cloned()
            .unwrap_or_else(|| if is_dark { "#161b22" } else { "#ffffff" }.to_string()),
        surface_elevated: colors
            .get("bg-surface-elevated")
            .cloned()
            .unwrap_or_else(|| if is_dark { "#21262d" } else { "#f6f8fa" }.to_string()),
        accent: colors
            .get("accent-primary")
            .cloned()
            .unwrap_or_else(|| if is_dark { "#2f81f7" } else { "#0969da" }.to_string()),
        text: colors
            .get("fg-primary")
            .cloned()
            .unwrap_or_else(|| if is_dark { "#f0f6fc" } else { "#1f2328" }.to_string()),
        status_success: colors
            .get("status-success-fg")
            .cloned()
            .unwrap_or_else(|| "#3fb950".to_string()),
        status_warning: colors
            .get("status-warning-fg")
            .cloned()
            .unwrap_or_else(|| "#d29922".to_string()),
        status_danger: colors
            .get("status-danger-fg")
            .cloned()
            .unwrap_or_else(|| "#f85149".to_string()),
    };

    ThemeSummary {
        id: pack.metadata.id.clone(),
        name: pack.metadata.name.clone(),
        author: pack.metadata.author.clone(),
        mode: pack.metadata.mode.clone(),
        is_builtin,
        description: pack.metadata.description.clone(),
        descriptions: pack.metadata.descriptions.clone(),
        preview,
    }
}
