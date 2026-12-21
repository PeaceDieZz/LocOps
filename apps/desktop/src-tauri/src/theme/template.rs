//! Starter template generator for custom user theme JSON files (ADR-0008, THEME_SCHEMA.md).

/// Returns a clean starter JSON template for user-created themes.
#[must_use]
pub fn generate_starter_theme_template() -> String {
    r##"{
  "schemaVersion": 1,
  "id": "my-custom-theme",
  "name": "My Custom Theme",
  "author": "Your Name",
  "version": "1.0.0",
  "mode": "dark",
  "description": "Custom LocOps theme with personalized surface and accent colors.",
  "descriptions": {
    "en-US": "Custom LocOps theme with personalized surface and accent colors.",
    "ru-RU": "Пользовательская тема LocOps с настраиваемыми цветами поверхностей и акцентов."
  },
  "appearance": {
    "colors": {
      "bg-canvas": "#090913",
      "bg-primary": "#0e0e1c",
      "bg-surface": "#151528",
      "bg-surface-hover": "#1d1c36",
      "bg-surface-elevated": "#222040",
      "bg-surface-active": "#2b2852",
      "fg-primary": "#f4f3fa",
      "fg-secondary": "#cdc9e0",
      "fg-muted": "#8f8aa8",
      "fg-inverse": "#0e0e1c",
      "border-subtle": "#211f3b",
      "border-default": "#302d54",
      "border-hover": "#484378",
      "border-focus": "#eb3b7a",
      "accent-primary": "#d6296f",
      "accent-hover": "#eb457d",
      "accent-active": "#bc1f60",
      "accent-subtle": "rgba(235, 69, 125, 0.16)",
      "accent-text": "#ffffff",
      "status-success-fg": "#34d399",
      "status-success-bg": "rgba(52, 211, 153, 0.15)",
      "status-success-border": "rgba(52, 211, 153, 0.3)",
      "status-warning-fg": "#fbbf24",
      "status-warning-bg": "rgba(251, 191, 36, 0.15)",
      "status-warning-border": "rgba(251, 191, 36, 0.3)",
      "status-danger-fg": "#f87171",
      "status-danger-bg": "rgba(248, 113, 113, 0.15)",
      "status-danger-border": "rgba(248, 113, 113, 0.32)",
      "status-info-fg": "#7c8cff",
      "status-info-bg": "rgba(124, 140, 255, 0.16)",
      "status-info-border": "rgba(124, 140, 255, 0.32)",
      "status-neutral-fg": "#8f8aa8",
      "status-neutral-bg": "rgba(143, 138, 168, 0.15)",
      "status-neutral-border": "rgba(143, 138, 168, 0.3)"
    },
    "radii": {
      "radius-xs": "4px",
      "radius-sm": "6px",
      "radius-md": "8px",
      "radius-lg": "12px",
      "radius-full": "9999px"
    }
  }
}
"##
    .to_string()
}
