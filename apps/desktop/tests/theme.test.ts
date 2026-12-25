import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  ThemeStore,
  DEFAULT_THEME_ID,
  BUILTIN_THEME_SUMMARIES,
  resolveThemeDescription,
} from '../src/shared/theme';

describe('Theme Engine & Gallery (LOC-0016)', () => {
  it('contains exactly 21 built-in presets conforming to specification', () => {
    expect(BUILTIN_THEME_SUMMARIES).toHaveLength(21);
    const ids = BUILTIN_THEME_SUMMARIES.map((t) => t.id);
    expect(DEFAULT_THEME_ID).toBe('locops-dark');
    expect(ids).toContain('locops-dark');
    expect(ids).toContain('locops-graphite');
    expect(ids).toContain('github-dark');
    expect(ids).toContain('midnight');
    expect(ids).toContain('nord');
    expect(ids).toContain('dracula');
    expect(ids).toContain('catppuccin-mocha');
    expect(ids).toContain('tokyo-night');
    expect(ids).toContain('solarized-dark');
    expect(ids).toContain('gruvbox-dark');
    expect(ids).toContain('one-dark');
    expect(ids).toContain('rose-pine');
    expect(ids).toContain('locops-light');
    expect(ids).toContain('high-contrast');
    expect(ids).toContain('github-light');
    expect(ids).toContain('catppuccin-latte');
    expect(ids).toContain('solarized-light');
    expect(ids).toContain('rose-pine-dawn');
    expect(ids).toContain('quiet-paper');
    expect(ids).toContain('zinc-neutral');
    expect(ids).toContain('kanagawa');

    for (const theme of BUILTIN_THEME_SUMMARIES) {
      expect(theme.is_builtin).toBe(true);
      expect(theme.preview.canvas).toBeDefined();
      expect(theme.preview.surface).toBeDefined();
      expect(theme.preview.accent).toBeDefined();
      expect(theme.preview.text).toBeDefined();
    }
  });

  describe('ThemeStore behavior', () => {
    let mockStorage: Record<string, string>;
    let mockStyle: Record<string, string>;
    let mockDocumentElement: {
      dataset: Record<string, string>;
      style: {
        setProperty: (prop: string, val: string) => void;
        removeProperty: (prop: string) => void;
        getPropertyValue: (prop: string) => string;
      };
    };

    beforeEach(() => {
      mockStorage = {};
      mockStyle = {};
      mockDocumentElement = {
        dataset: {},
        style: {
          setProperty: (prop: string, val: string) => {
            mockStyle[prop] = val;
          },
          removeProperty: (prop: string) => {
            delete mockStyle[prop];
          },
          getPropertyValue: (prop: string) => mockStyle[prop] ?? '',
        },
      };

      vi.stubGlobal('localStorage', {
        getItem: (key: string) => mockStorage[key] ?? null,
        setItem: (key: string, value: string) => {
          mockStorage[key] = value;
        },
        removeItem: (key: string) => {
          delete mockStorage[key];
        },
        clear: () => {
          mockStorage = {};
        },
      });

      vi.stubGlobal('document', {
        documentElement: mockDocumentElement,
      });

      vi.stubGlobal('window', {});
    });

    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it('initializes with default graphite theme when storage is empty', () => {
      const store = new ThemeStore();
      expect(store.activeThemeId).toBe(DEFAULT_THEME_ID);
      expect(store.previewThemeId).toBeNull();
    });

    it('restores saved theme preference from localStorage', () => {
      mockStorage['locops_theme_preference'] = 'nord';
      const store = new ThemeStore();
      expect(store.activeThemeId).toBe('nord');
    });

    it('applies theme tokens to DOM documentElement and updates dataset.themeMode', async () => {
      const store = new ThemeStore();
      await store.applyTheme('locops-light');

      expect(store.activeThemeId).toBe('locops-light');
      expect(mockStorage['locops_theme_preference']).toBe('locops-light');
      expect(mockDocumentElement.dataset.themeMode).toBe('light');
      expect(mockStyle['--bg-canvas']).toBe('#ebf0f4');
      expect(mockStyle['--bg-surface']).toBe('#ffffff');
      expect(mockStyle['--accent-primary']).toBe('#0969da');
    });

    it('handles temporary preview and cancels preview properly', async () => {
      const store = new ThemeStore();
      await store.applyTheme('dracula');
      expect(mockStyle['--accent-primary']).toBe('#bd93f9');

      // Start preview of tokyo-night
      await store.previewTheme('tokyo-night');
      expect(store.previewThemeId).toBe('tokyo-night');
      expect(store.activeThemeId).toBe('dracula');
      expect(mockStyle['--accent-primary']).toBe('#7aa2f7');

      // Cancel preview: must restore dracula tokens
      await store.cancelPreview();
      expect(store.previewThemeId).toBeNull();
      expect(store.activeThemeId).toBe('dracula');
      expect(mockStyle['--accent-primary']).toBe('#bd93f9');
    });

    it('switches back to default locops-dark theme when applied', async () => {
      const store = new ThemeStore();
      await store.applyTheme('midnight');
      expect(store.activeThemeId).toBe('midnight');

      await store.applyTheme(DEFAULT_THEME_ID);
      expect(store.activeThemeId).toBe(DEFAULT_THEME_ID);
      expect(mockStorage['locops_theme_preference']).toBe(DEFAULT_THEME_ID);
      expect(mockStyle['--bg-canvas']).toBe('#090913');
    });

    it('removes stale CSS custom properties when switching themes', () => {
      const store = new ThemeStore();
      store.applyTokensToDOM(
        { 'custom-extra': '#111111', 'accent-primary': '#222222' },
        'dark',
        false
      );
      expect(mockStyle['--custom-extra']).toBe('#111111');
      expect(mockStyle['--accent-primary']).toBe('#222222');

      store.applyTokensToDOM({ 'accent-primary': '#333333' }, 'light', false);
      expect(mockStyle['--custom-extra']).toBeUndefined();
      expect(mockStyle['--accent-primary']).toBe('#333333');
    });

    it('drops stale out-of-order async preview results and cancelled previews', async () => {
      const store = new ThemeStore();
      await store.applyTheme('dracula');

      let resolveSlow!: (tokens: Record<string, string>) => void;
      const slowPromise = new Promise<Record<string, string>>((r) => {
        resolveSlow = r;
      });
      let resolveFast!: (tokens: Record<string, string>) => void;
      const fastPromise = new Promise<Record<string, string>>((r) => {
        resolveFast = r;
      });

      const getTokensSpy = vi.spyOn(store, 'getTokens');
      getTokensSpy.mockImplementation((id: string) => {
        if (id === 'tokyo-night') return slowPromise;
        if (id === 'midnight') return fastPromise;
        return Promise.resolve({ 'accent-primary': '#bd93f9' });
      });

      const firstPreview = store.previewTheme('tokyo-night');
      const secondPreview = store.previewTheme('midnight');

      resolveFast({ 'accent-primary': '#00e5ff' });
      await secondPreview;
      expect(store.previewThemeId).toBe('midnight');
      expect(mockStyle['--accent-primary']).toBe('#00e5ff');

      resolveSlow({ 'accent-primary': '#7aa2f7' });
      await firstPreview;
      expect(store.previewThemeId).toBe('midnight');
      expect(mockStyle['--accent-primary']).toBe('#00e5ff');

      let resolveCancelled!: (tokens: Record<string, string>) => void;
      getTokensSpy.mockReturnValueOnce(
        new Promise((r) => {
          resolveCancelled = r;
        })
      );
      const pendingPreview = store.previewTheme('tokyo-night');
      await store.cancelPreview();
      resolveCancelled({ 'accent-primary': '#7aa2f7' });
      await pendingPreview;

      expect(store.previewThemeId).toBeNull();
      expect(store.activeThemeId).toBe('dracula');
    });
  });

  describe('resolveThemeDescription localization & optional custom maps', () => {
    it('resolves built-in theme descriptions through translation keys with fallback', () => {
      const builtin = BUILTIN_THEME_SUMMARIES[0]!;
      const resolved = resolveThemeDescription(builtin, 'ru-RU', (key) =>
        key === `settings.theme.desc.${builtin.id}` ? 'Фирменная палитра' : key
      );
      expect(resolved).toBe('Фирменная палитра');

      const fallback = resolveThemeDescription(builtin, 'fr-FR', (key) => key);
      expect(fallback).toBe(builtin.description);
    });

    it('resolves custom theme optional descriptions with exact, prefix, and plain fallback', () => {
      const customWithMap = {
        id: 'my-custom',
        is_builtin: false,
        description: 'Plain fallback description',
        descriptions: {
          'en-US': 'English map description',
          'ru-RU': 'Русское описание темы',
        },
      };

      expect(resolveThemeDescription(customWithMap, 'ru-RU', (k) => k)).toBe(
        'Русское описание темы'
      );
      expect(resolveThemeDescription(customWithMap, 'ru-BY', (k) => k)).toBe(
        'Русское описание темы'
      );
      expect(resolveThemeDescription(customWithMap, 'fr-FR', (k) => k)).toBe(
        'English map description'
      );

      const customPlainOnly = {
        id: 'plain-custom',
        is_builtin: false,
        description: 'Plain fallback description',
      };
      expect(resolveThemeDescription(customPlainOnly, 'ru-RU', (k) => k)).toBe(
        'Plain fallback description'
      );
    });
  });
});
