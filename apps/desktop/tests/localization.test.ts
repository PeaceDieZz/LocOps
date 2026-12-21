import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  localizationStore,
  t,
  translations,
  formatIcuMessage,
  formatAppError,
} from '../src/shared/i18n/localizationService.svelte';
import type { LocalePack } from '../src/types/domain';

describe('LocOps Dynamic Localization Engine (LOC-0014)', () => {
  beforeEach(() => {
    localizationStore.setLocale('ru-RU');
  });

  describe('1. Built-in Dictionary Symmetry & Parity', () => {
    it('guarantees 100% key parity between ru-RU and en-US', () => {
      const ruKeys = Object.keys(translations['ru-RU']).sort();
      const enKeys = Object.keys(translations['en-US']).sort();

      expect(ruKeys).toEqual(enKeys);
      expect(ruKeys.length).toBeGreaterThan(30);
    });

    it('verifies all error codes have localized translations', () => {
      const errorKeys = [
        'errors.INVALID_DOMAIN_NAME',
        'errors.INVALID_UPSTREAM_TARGET',
        'errors.ROUTE_CONFLICT',
        'errors.PROJECT_NOT_FOUND',
        'errors.VALIDATION_FAILED',
        'errors.ENTITY_NOT_FOUND',
        'errors.INVALID_LOCALE_PACK',
        'errors.DATABASE_ERROR',
        'errors.MIGRATION_ERROR',
        'errors.BACKUP_ERROR',
        'errors.ROLLBACK_ERROR',
        'errors.CONSTRAINT_VIOLATION',
        'errors.PLATFORM_ERROR',
        'errors.PERMISSION_DENIED',
        'errors.IO_ERROR',
        'errors.GATEWAY_ERROR',
        'errors.INTERNAL_ERROR',
      ];

      for (const key of errorKeys) {
        const ruMsg = translations['ru-RU'][key];
        const enMsg = translations['en-US'][key];
        expect(ruMsg).toBeDefined();
        expect(enMsg).toBeDefined();
        expect(ruMsg?.length).toBeGreaterThan(5);
        expect(enMsg?.length).toBeGreaterThan(5);
      }
    });
  });

  describe('2. ICU Plural Formatting (Russian Rules)', () => {
    const ruPluralPattern =
      '{count, plural, one {# проект} few {# проекта} many {# проектов} other {# проекта}}';

    it('formats singular (one): 1, 21, 31, 101', () => {
      expect(formatIcuMessage(ruPluralPattern, { count: 1 }, 'ru-RU')).toBe('1 проект');
      expect(formatIcuMessage(ruPluralPattern, { count: 21 }, 'ru-RU')).toBe('21 проект');
      expect(formatIcuMessage(ruPluralPattern, { count: 31 }, 'ru-RU')).toBe('31 проект');
      expect(formatIcuMessage(ruPluralPattern, { count: 101 }, 'ru-RU')).toBe('101 проект');
    });

    it('formats paucal (few): 2, 3, 4, 22, 102', () => {
      expect(formatIcuMessage(ruPluralPattern, { count: 2 }, 'ru-RU')).toBe('2 проекта');
      expect(formatIcuMessage(ruPluralPattern, { count: 3 }, 'ru-RU')).toBe('3 проекта');
      expect(formatIcuMessage(ruPluralPattern, { count: 4 }, 'ru-RU')).toBe('4 проекта');
      expect(formatIcuMessage(ruPluralPattern, { count: 22 }, 'ru-RU')).toBe('22 проекта');
      expect(formatIcuMessage(ruPluralPattern, { count: 102 }, 'ru-RU')).toBe('102 проекта');
    });

    it('formats plural (many): 0, 5, 11, 20, 100', () => {
      expect(formatIcuMessage(ruPluralPattern, { count: 0 }, 'ru-RU')).toBe('0 проектов');
      expect(formatIcuMessage(ruPluralPattern, { count: 5 }, 'ru-RU')).toBe('5 проектов');
      expect(formatIcuMessage(ruPluralPattern, { count: 11 }, 'ru-RU')).toBe('11 проектов');
      expect(formatIcuMessage(ruPluralPattern, { count: 20 }, 'ru-RU')).toBe('20 проектов');
      expect(formatIcuMessage(ruPluralPattern, { count: 100 }, 'ru-RU')).toBe('100 проектов');
    });

    it('translates projects.itemCount using active ru-RU locale', () => {
      localizationStore.setLocale('ru-RU');
      expect(t('projects.itemCount', { count: 1 })).toBe('1 проект');
      expect(t('projects.itemCount', { count: 3 })).toBe('3 проекта');
      expect(t('projects.itemCount', { count: 10 })).toBe('10 проектов');
    });
  });

  describe('3. ICU Plural Formatting (English Rules)', () => {
    const enPluralPattern = '{count, plural, one {# project} other {# projects}}';

    it('formats singular (one): 1', () => {
      expect(formatIcuMessage(enPluralPattern, { count: 1 }, 'en-US')).toBe('1 project');
    });

    it('formats other: 0, 2, 5, 42', () => {
      expect(formatIcuMessage(enPluralPattern, { count: 0 }, 'en-US')).toBe('0 projects');
      expect(formatIcuMessage(enPluralPattern, { count: 2 }, 'en-US')).toBe('2 projects');
      expect(formatIcuMessage(enPluralPattern, { count: 5 }, 'en-US')).toBe('5 projects');
      expect(formatIcuMessage(enPluralPattern, { count: 42 }, 'en-US')).toBe('42 projects');
    });

    it('translates projects.itemCount using active en-US locale', () => {
      localizationStore.setLocale('en-US');
      expect(t('projects.itemCount', { count: 1 })).toBe('1 project');
      expect(t('projects.itemCount', { count: 5 })).toBe('5 projects');
    });
  });

  describe('4. Dynamic Locale Pack Registration & Fallback', () => {
    it('registers external pack and translates existing keys', () => {
      const mockDePack: LocalePack = {
        metadata: {
          tag: 'de-DE',
          native_name: 'Deutsch',
          english_name: 'German',
          direction: 'ltr',
          schema_version: 1,
        },
        messages: {
          'app.title': 'LocOps Deutschland',
          'projects.title': 'Projekte',
          'projects.itemCount': '{count, plural, one {# Projekt} other {# Projekte}}',
        },
      };

      localizationStore.registerLocalePack(mockDePack);
      localizationStore.setLocale('de-DE');

      expect(localizationStore.locale).toBe('de-DE');
      expect(t('app.title')).toBe('LocOps Deutschland');
      expect(t('projects.title')).toBe('Projekte');
      expect(t('projects.itemCount', { count: 1 })).toBe('1 Projekt');
      expect(t('projects.itemCount', { count: 3 })).toBe('3 Projekte');
    });

    it('registers flat external pack (as returned by Rust backend) and activates it', () => {
      const mockZhPack: LocalePack = {
        schemaVersion: 1,
        tag: 'zh-CN',
        nativeName: '中文',
        englishName: 'Chinese',
        direction: 'ltr',
        messages: {
          'app.title': 'LocOps 中文',
          'projects.title': '项目',
        },
      };

      localizationStore.registerLocalePack(mockZhPack);
      localizationStore.setLocale('zh-CN');

      expect(localizationStore.locale).toBe('zh-CN');
      expect(t('app.title')).toBe('LocOps 中文');
      expect(t('projects.title')).toBe('项目');
    });

    it('transparently falls back to en-US for keys missing in user pack', () => {
      localizationStore.setLocale('de-DE');

      // 'routes.title' was not defined in mockDePack, must fall back to en-US
      expect(t('routes.title')).toBe('Proxy Routes');
      expect(t('gateway.title')).toBe('Caddy Gateway');
    });

    it('falls back to key itself if key does not exist anywhere', () => {
      expect(t('unregistered.custom.key')).toBe('unregistered.custom.key');
    });

    it('cycles through available locales with toggleLocale()', () => {
      localizationStore.setLocale('ru-RU');
      expect(localizationStore.locale).toBe('ru-RU');

      localizationStore.toggleLocale();
      // Next in catalog list
      expect(localizationStore.locale).not.toBe('ru-RU');
    });
  });

  describe('5. Error Formatting Integration', () => {
    it('formats AppError with localized message in active language', () => {
      localizationStore.setLocale('ru-RU');
      const err = {
        code: 'INVALID_LOCALE_PACK',
        message: 'Internal parse error',
        category: 'validation',
      };

      expect(formatAppError(err)).toContain('Недопустимый языковой пакет');

      localizationStore.setLocale('en-US');
      expect(formatAppError(err)).toContain('Invalid locale pack');
    });
  });

  describe('6. Rust Export Template Parity', () => {
    it('keeps Rust CANONICAL_MESSAGES in src-tauri/src/localization/template.rs synchronized 1:1 with en-US.ts', () => {
      const templatePath = path.resolve(
        import.meta.dirname,
        '../src-tauri/src/localization/template.rs'
      );
      const raw = fs.readFileSync(templatePath, 'utf-8');
      // Extract tuple keys cleanly regardless of formatting
      const tupleSection = raw.split('pub const CANONICAL_MESSAGES')[1]?.split('];')[0] ?? '';
      expect(tupleSection.length).toBeGreaterThan(100);

      const rustKeys = new Set<string>();
      const pairRegex = /\(\s*"([^"]+)"\s*,\s*"(?:\\.|[^"\\])*"\s*,?\s*\)/g;
      let m: RegExpExecArray | null;
      while ((m = pairRegex.exec(tupleSection)) !== null) {
        if (m[1]) rustKeys.add(m[1]);
      }

      const enKeys = new Set(Object.keys(translations['en-US']));
      const missingInRust = [...enKeys].filter((k) => !rustKeys.has(k));
      const extraInRust = [...rustKeys].filter((k) => !enKeys.has(k));

      expect(missingInRust).toEqual([]);
      expect(extraInRust).toEqual([]);
      expect(rustKeys.size).toBe(enKeys.size);
    });
  });
});
