import { describe, it, expect, beforeEach } from 'vitest';
import { localizationStore, t, translations } from '../src/shared/i18n/localizationService.svelte';
import {
  isTauriEnvironment,
  isMaximizedWindow,
  minimizeWindow,
  toggleMaximizeWindow,
  closeWindow,
} from '../src/shared/layout/window';

describe('Desktop Shell & Localization (LOC-0011)', () => {
  beforeEach(() => {
    localizationStore.setLocale('ru-RU');
  });

  it('translates keys in ru-RU by default', () => {
    expect(t('nav.projects')).toBe('Проекты');
    expect(t('nav.routes')).toBe('Маршруты');
    expect(t('titlebar.close')).toBe('Закрыть');
  });

  it('translates keys in en-US when switched', () => {
    localizationStore.setLocale('en-US');
    expect(t('nav.projects')).toBe('Projects');
    expect(t('nav.routes')).toBe('Routes');
    expect(t('titlebar.close')).toBe('Close');
  });

  it('toggles locale correctly between ru-RU and en-US', () => {
    expect(localizationStore.locale).toBe('ru-RU');
    localizationStore.toggleLocale();
    expect(localizationStore.locale).toBe('en-US');
    localizationStore.toggleLocale();
    expect(localizationStore.locale).toBe('ru-RU');
  });

  it('interpolates parameters into translations', () => {
    const interpolated = t('projects.count', { count: 42 });
    expect(interpolated).toBe('Всего проектов: 42');

    localizationStore.setLocale('en-US');
    const interpolatedEn = t('projects.count', { count: 42 });
    expect(interpolatedEn).toBe('Total projects: 42');
  });

  it('verifies dictionary symmetry between ru-RU and en-US', () => {
    const ruKeys = Object.keys(translations['ru-RU']).sort();
    const enKeys = Object.keys(translations['en-US']).sort();
    expect(ruKeys).toEqual(enKeys);
  });

  it('provides safe window abstraction in non-Tauri test harness', async () => {
    expect(isTauriEnvironment()).toBe(false);
    expect(await isMaximizedWindow()).toBe(false);

    // Should resolve cleanly without unhandled rejection
    await expect(minimizeWindow()).resolves.toBeUndefined();
    await expect(toggleMaximizeWindow()).resolves.toBeUndefined();
    await expect(closeWindow()).resolves.toBeUndefined();
  });
});
