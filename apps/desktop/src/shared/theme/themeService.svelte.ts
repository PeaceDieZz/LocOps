import { invoke } from '@tauri-apps/api/core';
import type { ThemeCatalog, ThemeSummary, ThemeMode } from '../../types/theme';

const THEME_STORAGE_KEY = 'locops_theme_preference';
export const DEFAULT_THEME_ID = 'locops-dark';

/**
 * Resolves a human-readable theme description for the active UI locale.
 * Built-in presets use LocalizationService keys (`settings.theme.desc.<id>`);
 * custom themes optionally provide a `descriptions` map by BCP 47 tag with
 * fallback to the plain `description` field.
 */
export function resolveThemeDescription(
  theme: Pick<ThemeSummary, 'id' | 'is_builtin' | 'description' | 'descriptions'>,
  locale: string,
  translate: (key: string) => string
): string {
  if (theme.is_builtin) {
    const key = `settings.theme.desc.${theme.id}`;
    const localized = translate(key);
    if (localized !== key) {
      return localized;
    }
    return theme.description ?? '';
  }

  if (theme.descriptions && typeof theme.descriptions === 'object') {
    const entries = Object.entries(theme.descriptions);
    const normalizedLocale = locale.trim().toLowerCase();
    const exactMatch = entries.find(([tag]) => tag.trim().toLowerCase() === normalizedLocale);
    if (exactMatch?.[1]) {
      return exactMatch[1];
    }

    const baseLang = normalizedLocale.split('-')[0];
    if (baseLang) {
      const prefixMatch = entries.find(([tag]) => {
        const normTag = tag.trim().toLowerCase();
        return normTag === baseLang || normTag.startsWith(`${baseLang}-`);
      });
      if (prefixMatch?.[1]) {
        return prefixMatch[1];
      }
    }

    const englishFallback = entries.find(([tag]) => {
      const normTag = tag.trim().toLowerCase();
      return normTag === 'en-us' || normTag === 'en';
    });
    if (englishFallback?.[1]) {
      return englishFallback[1];
    }
  }

  return theme.description ?? '';
}

export const BUILTIN_THEME_SUMMARIES: ThemeSummary[] = [
  {
    id: 'locops-dark',
    name: 'LocOps Dark',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Signature LocOps dark palette built on deep midnight indigo surfaces with vibrant magenta-coral accents inspired by the app emblem.',
    is_builtin: true,
    preview: {
      canvas: '#090913',
      surface: '#151528',
      surface_elevated: '#222040',
      accent: '#d6296f',
      text: '#f4f3fa',
      status_success: '#34d399',
      status_warning: '#fbbf24',
      status_danger: '#f87171',
    },
  },
  {
    id: 'locops-graphite',
    name: 'Graphite',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Classic infrastructure operations dark palette with subtle graphite surfaces and crisp borders.',
    is_builtin: true,
    preview: {
      canvas: '#090d13',
      surface: '#161b22',
      surface_elevated: '#21262d',
      accent: '#2f81f7',
      text: '#f0f6fc',
      status_success: '#3fb950',
      status_warning: '#d29922',
      status_danger: '#f85149',
    },
  },
  {
    id: 'github-dark',
    name: 'GitHub Dark',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Classic GitHub dark theme with neutral charcoal surfaces.',
    is_builtin: true,
    preview: {
      canvas: '#010409',
      surface: '#0d1117',
      surface_elevated: '#161b22',
      accent: '#1f6feb',
      text: '#e6edf3',
      status_success: '#2ea043',
      status_warning: '#d29922',
      status_danger: '#f85149',
    },
  },
  {
    id: 'midnight',
    name: 'Midnight OLED',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Pure black OLED power-saving theme with neon blue accents.',
    is_builtin: true,
    preview: {
      canvas: '#000000',
      surface: '#0a0a0a',
      surface_elevated: '#141414',
      accent: '#0070f3',
      text: '#ffffff',
      status_success: '#00e676',
      status_warning: '#ffab00',
      status_danger: '#ff1744',
    },
  },
  {
    id: 'nord',
    name: 'Nord',
    author: 'Arctic Ice Studio / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Arctic, north-bluish clean color palette.',
    is_builtin: true,
    preview: {
      canvas: '#242933',
      surface: '#2e3440',
      surface_elevated: '#3b4252',
      accent: '#88c0d0',
      text: '#eceff4',
      status_success: '#a3be8c',
      status_warning: '#ebcb8b',
      status_danger: '#bf616a',
    },
  },
  {
    id: 'dracula',
    name: 'Dracula',
    author: 'Zeno Rocha / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Iconic dark theme with purple and cyan accents.',
    is_builtin: true,
    preview: {
      canvas: '#1e1f29',
      surface: '#282a36',
      surface_elevated: '#343746',
      accent: '#bd93f9',
      text: '#f8f8f2',
      status_success: '#50fa7b',
      status_warning: '#f1fa8c',
      status_danger: '#ff5555',
    },
  },
  {
    id: 'catppuccin-mocha',
    name: 'Catppuccin Mocha',
    author: 'Catppuccin Org / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Soothing dark pastel theme with warm lavender accents.',
    is_builtin: true,
    preview: {
      canvas: '#11111b',
      surface: '#1e1e2e',
      surface_elevated: '#313244',
      accent: '#cba6f7',
      text: '#cdd6f4',
      status_success: '#a6e3a1',
      status_warning: '#f9e2af',
      status_danger: '#f38ba8',
    },
  },
  {
    id: 'tokyo-night',
    name: 'Tokyo Night',
    author: 'folke / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Downtown Tokyo neon night aesthetic.',
    is_builtin: true,
    preview: {
      canvas: '#16161e',
      surface: '#1a1b26',
      surface_elevated: '#24283b',
      accent: '#7aa2f7',
      text: '#c0caf5',
      status_success: '#9ece6a',
      status_warning: '#e0af68',
      status_danger: '#f7768e',
    },
  },
  {
    id: 'solarized-dark',
    name: 'Solarized Dark',
    author: 'Ethan Schoonover / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Precision-engineered low-contrast teal palette.',
    is_builtin: true,
    preview: {
      canvas: '#00212b',
      surface: '#002b36',
      surface_elevated: '#073642',
      accent: '#268bd2',
      text: '#93a1a1',
      status_success: '#859900',
      status_warning: '#b58900',
      status_danger: '#dc322f',
    },
  },
  {
    id: 'gruvbox-dark',
    name: 'Gruvbox Dark',
    author: 'morhetz / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Retro groove warm earthy dark palette.',
    is_builtin: true,
    preview: {
      canvas: '#1d2021',
      surface: '#282828',
      surface_elevated: '#3c3836',
      accent: '#fe8019',
      text: '#ebdbb2',
      status_success: '#b8bb26',
      status_warning: '#fabd2f',
      status_danger: '#fb4934',
    },
  },
  {
    id: 'one-dark',
    name: 'One Dark Pro',
    author: 'Binaryify / Atom / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Deep modern dark theme with vivid blue highlights.',
    is_builtin: true,
    preview: {
      canvas: '#21252b',
      surface: '#282c34',
      surface_elevated: '#2f343f',
      accent: '#61afef',
      text: '#abb2bf',
      status_success: '#98c379',
      status_warning: '#e5c07b',
      status_danger: '#e06c75',
    },
  },
  {
    id: 'rose-pine',
    name: 'Rosé Pine',
    author: 'Rosé Pine / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Minimalist warm dark palette with soft rose and pine tones.',
    is_builtin: true,
    preview: {
      canvas: '#14141d',
      surface: '#191724',
      surface_elevated: '#21202e',
      accent: '#eb6f92',
      text: '#e0def4',
      status_success: '#31748f',
      status_warning: '#f6c177',
      status_danger: '#eb6f92',
    },
  },
  {
    id: 'locops-light',
    name: 'LocOps Light',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'light',
    description: 'Crisp high-contrast day-time light theme.',
    is_builtin: true,
    preview: {
      canvas: '#ebf0f4',
      surface: '#ffffff',
      surface_elevated: '#f6f8fa',
      accent: '#0969da',
      text: '#1f2328',
      status_success: '#1a7f37',
      status_warning: '#9a6700',
      status_danger: '#d1242f',
    },
  },
  {
    id: 'high-contrast',
    name: 'High Contrast (WCAG AAA)',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Maximized contrast dark theme meeting strict accessibility standards.',
    is_builtin: true,
    preview: {
      canvas: '#000000',
      surface: '#050505',
      surface_elevated: '#121212',
      accent: '#58a6ff',
      text: '#ffffff',
      status_success: '#3fb950',
      status_warning: '#d29922',
      status_danger: '#ff7b72',
    },
  },
  {
    id: 'github-light',
    name: 'GitHub Light',
    author: 'GitHub',
    version: '1.0.0',
    mode: 'light',
    description:
      'Clean daytime developer theme with balanced gray surfaces and green/blue semantic markers.',
    is_builtin: true,
    preview: {
      canvas: '#f6f8fa',
      surface: '#ffffff',
      surface_elevated: '#eaeef2',
      accent: '#1f883d',
      text: '#1f2328',
      status_success: '#1a7f37',
      status_warning: '#9a6700',
      status_danger: '#cf222e',
    },
  },
  {
    id: 'catppuccin-latte',
    name: 'Catppuccin Latte',
    author: 'Catppuccin',
    version: '1.0.0',
    mode: 'light',
    description:
      'Soothing pastel light palette with warm cream surfaces and crisp lavender accents.',
    is_builtin: true,
    preview: {
      canvas: '#dce0e8',
      surface: '#e6e9ef',
      surface_elevated: '#ccd0da',
      accent: '#1e66f5',
      text: '#4c4f69',
      status_success: '#40a02b',
      status_warning: '#df8e1d',
      status_danger: '#d20f39',
    },
  },
  {
    id: 'solarized-light',
    name: 'Solarized Light',
    author: 'Ethan Schoonover',
    version: '1.0.0',
    mode: 'light',
    description: 'Warm low-glare sandstone light palette tuned for extended daytime readability.',
    is_builtin: true,
    preview: {
      canvas: '#eee8d5',
      surface: '#faf3de',
      surface_elevated: '#e4ddc8',
      accent: '#268bd2',
      text: '#073642',
      status_success: '#2f7a00',
      status_warning: '#8a6800',
      status_danger: '#c42b28',
    },
  },
  {
    id: 'rose-pine-dawn',
    name: 'Rosé Pine Dawn',
    author: 'Rosé Pine',
    version: '1.0.0',
    mode: 'light',
    description:
      'Gentle dawn light theme combining warm parchment tones with muted rose and pine accents.',
    is_builtin: true,
    preview: {
      canvas: '#f2e9e1',
      surface: '#fffaf3',
      surface_elevated: '#ede4db',
      accent: '#d7827e',
      text: '#575279',
      status_success: '#286983',
      status_warning: '#b56e17',
      status_danger: '#b4637a',
    },
  },
  {
    id: 'quiet-paper',
    name: 'Quiet Paper',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'light',
    description:
      'Neutral warm-stone monochrome light workspace inspired by Linear and Vercel light modes.',
    is_builtin: true,
    preview: {
      canvas: '#f4f4f5',
      surface: '#ffffff',
      surface_elevated: '#ededef',
      accent: '#27272a',
      text: '#18181b',
      status_success: '#15803d',
      status_warning: '#a16207',
      status_danger: '#b91c1c',
    },
  },
  {
    id: 'zinc-neutral',
    name: 'Zinc Neutral',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Distraction-free neutral charcoal dark palette without cool blue cast, styled after shadcn zinc.',
    is_builtin: true,
    preview: {
      canvas: '#09090b',
      surface: '#18181b',
      surface_elevated: '#27272a',
      accent: '#3b82f6',
      text: '#fafafa',
      status_success: '#4ade80',
      status_warning: '#fbbf24',
      status_danger: '#f87171',
    },
  },
  {
    id: 'kanagawa',
    name: 'Kanagawa',
    author: 'Rebelot / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description:
      "Warm ink-wash dark palette inspired by Katsushika Hokusai's Great Wave and muted amber hues.",
    is_builtin: true,
    preview: {
      canvas: '#16161d',
      surface: '#252530',
      surface_elevated: '#363646',
      accent: '#7e9cd8',
      text: '#dcd7ba',
      status_success: '#98bb6c',
      status_warning: '#e6c384',
      status_danger: '#e82424',
    },
  },
];

function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export class ThemeStore {
  activeThemeId = $state<string>(DEFAULT_THEME_ID);
  previewThemeId = $state<string | null>(null);
  catalog = $state<ThemeCatalog>({
    themes: BUILTIN_THEME_SUMMARIES,
    active_theme_id: DEFAULT_THEME_ID,
    diagnostics: [],
  });
  cachedTokens = $state<Record<string, Record<string, string>>>({});
  isLoading = $state(false);
  error = $state<string | null>(null);

  private transitionTimer: ReturnType<typeof setTimeout> | null = null;
  private cancelPreviewTimer: ReturnType<typeof setTimeout> | null = null;
  private hoverPreviewTimer: ReturnType<typeof setTimeout> | null = null;
  private appliedTokenKeys: string[] = [];
  private displayedThemeId: string | null = null;
  private previewSeq = 0;
  private onThemeChange: ((themeId: string) => void) | null = null;

  constructor() {
    this.readSavedPreference();
  }

  setOnThemeChange(cb: ((themeId: string) => void) | null): void {
    this.onThemeChange = cb;
  }

  private readSavedPreference(): void {
    if (typeof window === 'undefined') return;
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved && typeof saved === 'string' && saved.trim() !== '') {
        this.activeThemeId = saved.trim();
        this.catalog.active_theme_id = this.activeThemeId;
      }
    } catch {
      // localStorage may not be available; keep default
    }
  }

  async init(): Promise<void> {
    this.readSavedPreference();
    await this.loadCatalog();
    await this.applyTheme(this.activeThemeId, false);
  }

  async loadCatalog(): Promise<void> {
    if (!isTauri()) {
      return;
    }
    this.isLoading = true;
    this.error = null;
    try {
      const [cat, allTokens] = await Promise.all([
        invoke<ThemeCatalog>('theme_list_catalog', {
          activeId: this.activeThemeId,
        }),
        invoke<Record<string, Record<string, string>>>('theme_list_all_tokens').catch(() => null),
      ]);
      if (allTokens && typeof allTokens === 'object') {
        this.cachedTokens = { ...this.cachedTokens, ...allTokens };
      }
      if (cat && cat.themes && cat.themes.length > 0) {
        this.catalog = cat;
        if (!cat.themes.some((t) => t.id === this.activeThemeId)) {
          // If active theme no longer exists in catalog, fallback to default
          this.activeThemeId = DEFAULT_THEME_ID;
          this.catalog.active_theme_id = DEFAULT_THEME_ID;
          if (typeof window !== 'undefined') {
            try {
              localStorage.setItem(THEME_STORAGE_KEY, DEFAULT_THEME_ID);
            } catch {
              // ignore
            }
          }
        }
      }
    } catch (err) {
      console.warn('theme_list_catalog failed or running in non-tauri context:', err);
      // Keep builtin catalog fallback
    } finally {
      this.isLoading = false;
    }
  }

  clearScheduledPreview(): void {
    if (this.cancelPreviewTimer) {
      clearTimeout(this.cancelPreviewTimer);
      this.cancelPreviewTimer = null;
    }
    if (this.hoverPreviewTimer) {
      clearTimeout(this.hoverPreviewTimer);
      this.hoverPreviewTimer = null;
    }
  }

  schedulePreviewTheme(id: string, delayMs = 85): void {
    this.clearScheduledPreview();
    this.hoverPreviewTimer = setTimeout(() => {
      this.hoverPreviewTimer = null;
      void this.previewTheme(id);
    }, delayMs);
  }

  scheduleCancelPreview(delayMs = 150): void {
    this.clearScheduledPreview();
    this.cancelPreviewTimer = setTimeout(() => {
      this.cancelPreviewTimer = null;
      void this.cancelPreview();
    }, delayMs);
  }

  async applyTheme(id: string, animate = true, persist = true): Promise<void> {
    this.clearScheduledPreview();
    const seq = ++this.previewSeq;
    try {
      const tokens = await this.getTokens(id);
      if (seq !== this.previewSeq) {
        return;
      }
      this.activeThemeId = id;
      this.previewThemeId = null;
      this.displayedThemeId = id;
      this.catalog.active_theme_id = id;

      if (typeof window !== 'undefined' && persist) {
        try {
          localStorage.setItem(THEME_STORAGE_KEY, id);
        } catch {
          // ignore
        }
      }

      const summary = this.catalog.themes.find((t) => t.id === id);
      const mode = summary?.mode ?? 'dark';
      this.applyTokensToDOM(tokens, mode, animate);
      if (persist) {
        this.onThemeChange?.(id);
        if (isTauri()) {
          void import('@tauri-apps/api/event').then(({ emit }) =>
            emit('locops://theme-changed', id)
          );
        }
      }
    } catch (err) {
      console.error('Failed to apply theme ' + id + ':', err);
      this.error = String(err);
      if (id !== DEFAULT_THEME_ID && seq === this.previewSeq) {
        await this.applyTheme(DEFAULT_THEME_ID, animate, persist);
      }
    }
  }

  async previewTheme(id: string | null): Promise<void> {
    this.clearScheduledPreview();
    const targetId = id ?? this.activeThemeId;
    if (targetId === this.displayedThemeId) {
      return;
    }

    const seq = ++this.previewSeq;
    if (!id || id === this.activeThemeId) {
      this.previewThemeId = null;
      await this.applyTheme(this.activeThemeId, true, false);
      return;
    }

    try {
      const tokens = await this.getTokens(id);
      if (seq !== this.previewSeq) {
        return;
      }
      this.previewThemeId = id;
      this.displayedThemeId = id;
      const summary = this.catalog.themes.find((t) => t.id === id);
      const mode = summary?.mode ?? 'dark';
      this.applyTokensToDOM(tokens, mode);
    } catch (err) {
      console.warn('Failed to preview theme ' + id + ':', err);
    }
  }

  async cancelPreview(): Promise<void> {
    this.clearScheduledPreview();
    const hadPreview = this.previewThemeId !== null || this.displayedThemeId !== this.activeThemeId;
    this.previewSeq++;
    this.previewThemeId = null;
    if (hadPreview) {
      await this.applyTheme(this.activeThemeId, true, false);
    }
  }

  async resetToDefault(): Promise<void> {
    await this.applyTheme(DEFAULT_THEME_ID);
  }

  async getTokens(id: string): Promise<Record<string, string>> {
    if (this.cachedTokens[id]) {
      return this.cachedTokens[id];
    }

    if (isTauri()) {
      try {
        const tokens = await invoke<Record<string, string>>('theme_get_tokens', { id });
        if (tokens && typeof tokens === 'object') {
          this.cachedTokens[id] = tokens;
          return tokens;
        }
      } catch (err) {
        console.warn(
          'theme_get_tokens failed for ' + id + ', falling back to preview values:',
          err
        );
      }
    }

    // Fallback: derive partial tokens from summary preview
    const summary = this.catalog.themes.find((t) => t.id === id);
    if (summary) {
      const derived: Record<string, string> = {
        'bg-canvas': summary.preview.canvas,
        'bg-surface': summary.preview.surface,
        'bg-surface-elevated': summary.preview.surface_elevated,
        'accent-primary': summary.preview.accent,
        'fg-primary': summary.preview.text,
        'status-success-fg': summary.preview.status_success,
        'status-warning-fg': summary.preview.status_warning,
        'status-danger-fg': summary.preview.status_danger,
      };
      this.cachedTokens[id] = derived;
      return derived;
    }

    return {};
  }

  applyTokensToDOM(tokens: Record<string, string>, mode: ThemeMode, animate = true): void {
    if (typeof document === 'undefined') return;

    const root = document.documentElement;

    // Enable smooth, uniform 300ms cross-fade during theme token transition
    if (animate && root && root.classList) {
      if (this.transitionTimer) {
        clearTimeout(this.transitionTimer);
        this.transitionTimer = null;
      }
      root.classList.add('theme-transitioning');
      this.transitionTimer = setTimeout(() => {
        if (root && root.classList) {
          root.classList.remove('theme-transitioning');
        }
        this.transitionTimer = null;
      }, 340);
    }

    if (root) {
      root.dataset.themeMode = mode;

      const nextKeys: string[] = [];
      for (const [key, value] of Object.entries(tokens)) {
        if (key && value && typeof value === 'string') {
          const cssVar = '--' + key;
          nextKeys.push(cssVar);
          root.style.setProperty(cssVar, value);
        }
      }

      if (typeof root.style?.removeProperty === 'function') {
        for (const prevKey of this.appliedTokenKeys) {
          if (!nextKeys.includes(prevKey)) {
            root.style.removeProperty(prevKey);
          }
        }
      }

      this.appliedTokenKeys = nextKeys;
    }
  }

  async openThemesFolder(): Promise<void> {
    if (!isTauri()) return;
    await invoke('theme_open_folder');
  }

  async saveTemplateToFile(): Promise<string | null> {
    if (isTauri()) {
      return await invoke<string | null>('theme_save_template_file');
    }
    const template = await this.getTemplate();
    const blob = new Blob([template], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'locops-theme-template.json';
    a.click();
    URL.revokeObjectURL(url);
    return 'locops-theme-template.json';
  }

  async getTemplate(): Promise<string> {
    if (isTauri()) {
      try {
        return await invoke<string>('theme_get_template');
      } catch {
        // fallback
      }
    }
    return JSON.stringify(
      {
        schemaVersion: 1,
        id: 'my-custom-theme',
        name: 'My Custom Theme',
        author: 'Your Name',
        version: '1.0.0',
        mode: 'dark',
        description: 'Custom LocOps theme with personalized surface and accent colors.',
        descriptions: {
          'en-US': 'Custom LocOps theme with personalized surface and accent colors.',
          'ru-RU': 'Пользовательская тема LocOps с настраиваемыми цветами поверхностей и акцентов.',
        },
        appearance: {
          colors: {
            'bg-canvas': '#090913',
            'bg-primary': '#0e0e1c',
            'bg-surface': '#151528',
            'bg-surface-hover': '#1d1c36',
            'bg-surface-elevated': '#222040',
            'bg-surface-active': '#2b2852',
            'fg-primary': '#f4f3fa',
            'fg-secondary': '#cdc9e0',
            'fg-muted': '#8f8aa8',
            'fg-inverse': '#0e0e1c',
            'border-subtle': '#211f3b',
            'border-default': '#302d54',
            'border-hover': '#484378',
            'border-focus': '#eb3b7a',
            'accent-primary': '#d6296f',
            'accent-hover': '#eb457d',
            'accent-active': '#bc1f60',
            'accent-subtle': 'rgba(235, 69, 125, 0.16)',
            'accent-text': '#ffffff',
            'status-success-fg': '#34d399',
            'status-success-bg': 'rgba(52, 211, 153, 0.15)',
            'status-success-border': 'rgba(52, 211, 153, 0.3)',
            'status-warning-fg': '#fbbf24',
            'status-warning-bg': 'rgba(251, 191, 36, 0.15)',
            'status-warning-border': 'rgba(251, 191, 36, 0.3)',
            'status-danger-fg': '#f87171',
            'status-danger-bg': 'rgba(248, 113, 113, 0.15)',
            'status-danger-border': 'rgba(248, 113, 113, 0.32)',
            'status-info-fg': '#7c8cff',
            'status-info-bg': 'rgba(124, 140, 255, 0.16)',
            'status-info-border': 'rgba(124, 140, 255, 0.32)',
            'status-neutral-fg': '#8f8aa8',
            'status-neutral-bg': 'rgba(143, 138, 168, 0.15)',
            'status-neutral-border': 'rgba(143, 138, 168, 0.3)',
          },
          radii: {
            'radius-xs': '4px',
            'radius-sm': '6px',
            'radius-md': '8px',
            'radius-lg': '12px',
            'radius-full': '9999px',
          },
        },
      },
      null,
      2
    );
  }

  async saveUserTheme(jsonContent: string): Promise<ThemeSummary> {
    if (!isTauri()) {
      throw new Error('Not running in Tauri environment');
    }
    const summary = await invoke<ThemeSummary>('theme_save_user_theme', { jsonContent });
    await this.loadCatalog();
    return summary;
  }

  async deleteUserTheme(id: string): Promise<void> {
    if (!isTauri()) {
      throw new Error('Not running in Tauri environment');
    }
    await invoke('theme_delete_user_theme', { id });
    if (this.activeThemeId === id) {
      await this.applyTheme(DEFAULT_THEME_ID);
    }
    await this.loadCatalog();
  }
}

export const themeStore = new ThemeStore();
