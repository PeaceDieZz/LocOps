import { invoke } from '@tauri-apps/api/core';
import type { ThemeCatalog, ThemeSummary, ThemeMode } from '../../types/theme';
import {
  BUILTIN_THEME_SUMMARIES,
  DEFAULT_THEME_ID,
  resolveThemeDescription,
} from './builtinThemes';

export { BUILTIN_THEME_SUMMARIES, DEFAULT_THEME_ID, resolveThemeDescription };

const THEME_STORAGE_KEY = 'locops_theme_preference';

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
