/**
 * LocOps Theme Engine Types (LOC-0016, ADR-0008, THEME_SCHEMA.md)
 */

export type ThemeMode = 'dark' | 'light';

export interface ThemeMetadata {
  id: string;
  name: string;
  author?: string;
  version?: string;
  mode: ThemeMode;
  description?: string;
  descriptions?: Record<string, string>;
  is_builtin: boolean;
}

export interface ThemeAppearance {
  colors: Record<string, string>;
  radius?: Record<string, string>;
}

export interface ThemePack {
  schemaVersion: number;
  metadata: ThemeMetadata;
  appearance: ThemeAppearance;
}

export interface ThemePreviewColors {
  canvas: string;
  surface: string;
  surface_elevated: string;
  accent: string;
  text: string;
  status_success: string;
  status_warning: string;
  status_danger: string;
}

export interface ThemeSummary {
  id: string;
  name: string;
  author?: string;
  version?: string;
  mode: ThemeMode;
  description?: string;
  descriptions?: Record<string, string>;
  is_builtin: boolean;
  preview: ThemePreviewColors;
}

export interface ThemeDiagnostic {
  file_name: string;
  error_code: string;
  message: string;
}

export interface ThemeCatalog {
  themes: ThemeSummary[];
  active_theme_id: string;
  diagnostics: ThemeDiagnostic[];
}
