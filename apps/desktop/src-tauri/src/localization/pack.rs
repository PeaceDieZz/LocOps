//! Locale pack data structures, catalog definitions, and diagnostics.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Metadata header stored in a locale pack JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleMetadata {
    /// BCP 47 language tag (e.g., "en-US", "ru-RU", "de-DE").
    pub tag: String,
    /// Native language name.
    #[serde(alias = "nativeName")]
    pub native_name: String,
    /// English language name.
    #[serde(alias = "englishName")]
    pub english_name: String,
    /// Text flow direction: "ltr" or "rtl".
    #[serde(default = "default_direction")]
    pub direction: String,
    /// Schema version, must be 1.
    #[serde(alias = "schemaVersion")]
    pub schema_version: u32,
    /// Optional ISO 3166-1 alpha-2 country code for UI flag rendering (e.g. "DE", "US").
    #[serde(default, alias = "countryCode", alias = "country_code")]
    pub flag: Option<String>,
}

fn default_direction() -> String {
    "ltr".to_string()
}

/// Extracts an uppercase 2-letter ISO region subtag from a BCP 47 tag when present
/// (e.g. `"zh-CN"` -> `Some("CN")`, `"sr-Cyrl-RS"` -> `Some("RS")`).
#[must_use]
pub fn extract_region_from_tag(tag: &str) -> Option<String> {
    let mut parts = tag.split('-');
    let _lang = parts.next()?;
    for subtag in parts {
        if subtag.len() == 2 && subtag.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some(subtag.to_ascii_uppercase());
        }
    }
    None
}

/// In-memory locale pack containing metadata and key-value message pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalePack {
    #[serde(flatten)]
    pub metadata: LocaleMetadata,
    pub messages: HashMap<String, String>,
}

/// Lightweight summary of a discovered locale for UI catalog presentation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocaleSummary {
    pub tag: String,
    pub native_name: String,
    pub english_name: String,
    pub direction: String,
    #[serde(default)]
    pub flag: Option<String>,
    pub is_builtin: bool,
    pub completeness_pct: f32,
    pub total_keys: usize,
    pub missing_keys_count: usize,
}

/// Diagnostic warning or error for an invalid external locale pack file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleDiagnostic {
    pub file_name: String,
    pub error_code: String,
    pub message: String,
}

/// Full localization catalog returned to the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocaleCatalog {
    pub locales: Vec<LocaleSummary>,
    pub diagnostics: Vec<LocaleDiagnostic>,
    pub user_locales_dir: String,
}
