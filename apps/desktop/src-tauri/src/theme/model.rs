//! Data models, JSON schema structures, and summaries for the Theme Engine (LOC-0016).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Metadata header stored in a theme JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeMetadata {
    /// Stable identifier / slug (e.g. "locops-graphite", "nord", "dracula").
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Theme author or source.
    #[serde(default)]
    pub author: Option<String>,
    /// Theme document version (e.g. "1.0.0").
    #[serde(default = "default_version")]
    pub version: String,
    /// Theme document schema version. Must be 1.
    #[serde(alias = "schemaVersion")]
    pub schema_version: u32,
    /// Color mode: "dark" or "light".
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Optional short description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional localized descriptions keyed by BCP 47 locale tag (e.g. "en-US", "ru-RU").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptions: Option<HashMap<String, String>>,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

fn default_mode() -> String {
    "dark".to_string()
}

/// Token collection defined in the theme JSON `appearance` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ThemeAppearance {
    /// Allowlisted semantic CSS color properties and their values.
    pub colors: HashMap<String, String>,
    /// Optional custom radii overrides.
    #[serde(default)]
    pub radii: Option<HashMap<String, String>>,
    /// Optional custom shadow overrides.
    #[serde(default)]
    pub shadows: Option<HashMap<String, String>>,
}

/// Complete theme document as parsed from JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePack {
    #[serde(flatten)]
    pub metadata: ThemeMetadata,
    pub appearance: ThemeAppearance,
}

/// Representative preview colors extracted from a theme for gallery swatches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePreviewColors {
    pub canvas: String,
    pub surface: String,
    pub surface_elevated: String,
    pub accent: String,
    pub text: String,
    pub status_success: String,
    pub status_warning: String,
    pub status_danger: String,
}

/// Lightweight summary representation of a theme for UI gallery presentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSummary {
    pub id: String,
    pub name: String,
    pub author: Option<String>,
    pub mode: String,
    pub is_builtin: bool,
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptions: Option<HashMap<String, String>>,
    pub preview: ThemePreviewColors,
}

/// Diagnostic error report for invalid or corrupted user theme files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeDiagnostic {
    pub file_name: String,
    pub error_code: String,
    pub message: String,
}

/// Complete catalog of discovered themes and diagnostics returned to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeCatalog {
    pub active_theme_id: String,
    pub themes: Vec<ThemeSummary>,
    pub diagnostics: Vec<ThemeDiagnostic>,
}
