export interface ProjectColorPreset {
  id: string;
  label: string;
  cssColor: string;
}

export const PROJECT_COLOR_PRESETS: ProjectColorPreset[] = [
  { id: 'accent', label: 'Accent', cssColor: 'var(--accent-primary)' },
  { id: 'blue', label: 'Blue', cssColor: '#3b82f6' },
  { id: 'emerald', label: 'Emerald', cssColor: '#10b981' },
  { id: 'amber', label: 'Amber', cssColor: '#f59e0b' },
  { id: 'rose', label: 'Rose', cssColor: '#f43f5e' },
  { id: 'violet', label: 'Violet', cssColor: '#8b5cf6' },
  { id: 'cyan', label: 'Cyan', cssColor: '#06b6d4' },
  { id: 'orange', label: 'Orange', cssColor: '#f97316' },
  { id: 'pink', label: 'Pink', cssColor: '#ec4899' },
  { id: 'slate', label: 'Slate', cssColor: '#64748b' },
];

const PRESET_CSS_MAP = new Map<string, string>(
  PROJECT_COLOR_PRESETS.map((preset) => [preset.id, preset.cssColor])
);

const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

export function normalizeProjectColor(color?: string | null): string {
  const trimmed = color?.trim().toLowerCase();
  if (!trimmed) return 'accent';
  if (PRESET_CSS_MAP.has(trimmed)) return trimmed;
  if (HEX_COLOR_PATTERN.test(trimmed)) return trimmed;
  return 'accent';
}

export function resolveProjectColorCss(color?: string | null): string {
  const normalized = normalizeProjectColor(color);
  return PRESET_CSS_MAP.get(normalized) ?? normalized;
}

/** Resolves a valid #RRGGBB seed value for native <input type="color"> pickers. */
export function resolveColorInputHex(color?: string | null): string {
  const normalized = normalizeProjectColor(color);
  if (HEX_COLOR_PATTERN.test(normalized)) {
    return normalized;
  }
  const preset = PRESET_CSS_MAP.get(normalized);
  if (preset && HEX_COLOR_PATTERN.test(preset)) {
    return preset;
  }
  return '#2f81f7';
}
