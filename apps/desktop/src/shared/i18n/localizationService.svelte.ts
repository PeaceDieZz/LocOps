import { invoke } from '@tauri-apps/api/core';
import type { LocaleCatalog, LocalePack } from '../../types/domain';
import { isAppError } from '../../types/errors';
import { ruRU } from './locales/ru-RU';
import { enUS } from './locales/en-US';

export type BuiltinLocale = 'ru-RU' | 'en-US';
export type Locale = string;

export const translations: Record<BuiltinLocale, Record<string, string>> = {
  'ru-RU': ruRU,
  'en-US': enUS,
};

/**
 * Formats an ICU message string supporting parameters and plural category branches.
 *
 * Standard ICU syntax:
 *   "{count, plural, one {# проект} few {# проекта} many {# проектов} other {# проекта}}"
 */
export function formatIcuMessage(
  template: string,
  params: Record<string, string | number> | undefined,
  locale: string
): string {
  if (!params) return template;

  const pluralRule = new Intl.PluralRules(locale === 'ru-RU' ? 'ru' : 'en');
  let result = '';
  let i = 0;

  while (i < template.length) {
    if (template[i] === '{') {
      const firstComma = template.indexOf(',', i);
      const closeBrace = template.indexOf('}', i);
      if (firstComma !== -1 && (closeBrace === -1 || firstComma < closeBrace)) {
        const paramName = template.slice(i + 1, firstComma).trim();
        const restAfterName = template.slice(firstComma + 1).trimStart();
        if (restAfterName.startsWith('plural')) {
          const pluralStart = template.indexOf('plural', firstComma);
          const secondComma = template.indexOf(',', pluralStart);
          if (secondComma !== -1) {
            let depth = 1;
            let pos = secondComma + 1;
            while (pos < template.length && depth > 0) {
              if (template[pos] === '{') depth++;
              else if (template[pos] === '}') depth--;
              pos++;
            }
            if (depth === 0) {
              const branchesText = template.slice(secondComma + 1, pos - 1);
              const val = Number(params[paramName] ?? 0);
              const category = pluralRule.select(val);

              const branches: Record<string, string> = {};
              let bPos = 0;
              while (bPos < branchesText.length) {
                while (bPos < branchesText.length && /\s/.test(branchesText[bPos]!)) bPos++;
                if (bPos >= branchesText.length) break;

                const catStart = bPos;
                while (bPos < branchesText.length && /[^\s{]/.test(branchesText[bPos]!)) bPos++;
                const catName = branchesText.slice(catStart, bPos);

                while (bPos < branchesText.length && /\s/.test(branchesText[bPos]!)) bPos++;
                if (branchesText[bPos] === '{') {
                  bPos++;
                  const contentStart = bPos;
                  let bDepth = 1;
                  while (bPos < branchesText.length && bDepth > 0) {
                    if (branchesText[bPos] === '{') bDepth++;
                    else if (branchesText[bPos] === '}') bDepth--;
                    bPos++;
                  }
                  branches[catName] = branchesText
                    .slice(contentStart, bPos - 1)
                    .replace(/#/g, String(val));
                }
              }

              result += branches[category] ?? branches['other'] ?? String(val);
              i = pos;
              continue;
            }
          }
        }
      }
    }
    result += template[i];
    i++;
  }

  // Regular parameter interpolation: {name}
  for (const [k, v] of Object.entries(params)) {
    result = result.replace(new RegExp(`\\{${k}\\}`, 'g'), String(v));
  }

  return result;
}

export class LocalizationStore {
  locale = $state<string>('ru-RU');
  direction = $state<'ltr' | 'rtl'>('ltr');
  catalog = $state<LocaleCatalog>({
    locales: [
      {
        tag: 'ru-RU',
        native_name: 'Русский',
        english_name: 'Russian',
        direction: 'ltr',
        flag: 'RU',
        is_builtin: true,
        completeness_pct: 100,
        total_keys: Object.keys(translations['ru-RU']).length,
        missing_keys_count: 0,
      },
      {
        tag: 'en-US',
        native_name: 'English',
        english_name: 'English',
        direction: 'ltr',
        flag: 'US',
        is_builtin: true,
        completeness_pct: 100,
        total_keys: Object.keys(translations['en-US']).length,
        missing_keys_count: 0,
      },
    ],
    diagnostics: [],
    user_locales_dir: '',
  });

  externalPacks = $state<Record<string, Record<string, string>>>({});
  isLoading = $state(false);
  private onLocaleChange: ((locale: string) => void) | null = null;

  setOnLocaleChange(cb: ((locale: string) => void) | null): void {
    this.onLocaleChange = cb;
  }

  registerLocalePack(pack: LocalePack): void {
    const tag = pack.tag ?? pack.metadata?.tag;
    if (!tag) {
      console.error('Cannot register locale pack: missing tag in pack', pack);
      return;
    }
    this.externalPacks[tag] = pack.messages;
    const existing = this.catalog.locales.find((l) => l.tag === tag);
    if (!existing) {
      const nativeName =
        pack.native_name ??
        pack.nativeName ??
        pack.metadata?.native_name ??
        pack.metadata?.nativeName ??
        tag;
      const englishName =
        pack.english_name ??
        pack.englishName ??
        pack.metadata?.english_name ??
        pack.metadata?.englishName ??
        tag;
      const direction = (pack.direction ?? pack.metadata?.direction ?? 'ltr') as 'ltr' | 'rtl';
      const flag =
        pack.flag ??
        pack.countryCode ??
        pack.country_code ??
        pack.metadata?.flag ??
        pack.metadata?.countryCode ??
        pack.metadata?.country_code ??
        null;

      this.catalog.locales.push({
        tag,
        native_name: nativeName,
        english_name: englishName,
        direction,
        flag,
        is_builtin: false,
        completeness_pct: 100,
        total_keys: Object.keys(pack.messages).length,
        missing_keys_count: 0,
      });
    }
  }

  async loadCatalog(): Promise<LocaleCatalog> {
    try {
      const result = await invoke<LocaleCatalog>('locale_get_catalog');
      this.catalog = result;
      return result;
    } catch {
      return this.catalog;
    }
  }

  async switchLocale(targetTag: string, persist = true): Promise<void> {
    const previousLocale = this.locale;
    const isBuiltin = targetTag === 'ru-RU' || targetTag === 'en-US';
    if (!isBuiltin && !this.externalPacks[targetTag]) {
      try {
        const pack = await invoke<LocalePack>('locale_load_pack', { tag: targetTag });
        this.registerLocalePack(pack);
      } catch (err) {
        console.error(`Failed to load external locale pack '${targetTag}':`, err);
        return;
      }
    }

    this.locale = targetTag;
    const found = this.catalog.locales.find((l) => l.tag === targetTag);
    this.direction = (found?.direction as 'ltr' | 'rtl') ?? 'ltr';

    if (typeof document !== 'undefined') {
      document.documentElement.lang = targetTag;
      document.documentElement.dir = this.direction;
    }

    if (persist && previousLocale !== targetTag) {
      this.onLocaleChange?.(targetTag);
      if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
        void import('@tauri-apps/api/event').then(({ emit }) =>
          emit('locops://locale-changed', targetTag)
        );
      }
    }
  }

  setLocale(l: string): void {
    void this.switchLocale(l);
  }

  toggleLocale(): void {
    const available = this.catalog.locales.map((l) => l.tag);
    if (available.length <= 2) {
      void this.switchLocale(this.locale === 'ru-RU' ? 'en-US' : 'ru-RU');
      return;
    }
    const idx = available.indexOf(this.locale);
    const nextIdx = (idx + 1) % available.length;
    const nextLocale = available[nextIdx];
    if (nextLocale) {
      void this.switchLocale(nextLocale);
    }
  }

  async openLocalesFolder(): Promise<void> {
    await invoke('locale_open_folder');
  }

  async saveTemplateToFile(): Promise<string | null> {
    if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
      return await invoke<string | null>('locale_save_template_file');
    }
    const template = await this.getTemplate();
    const blob = new Blob([template], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'locops-locale-template.json';
    a.click();
    URL.revokeObjectURL(url);
    return 'locops-locale-template.json';
  }

  async getTemplate(): Promise<string> {
    if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
      try {
        return await invoke<string>('locale_get_template');
      } catch {
        // fallback to client-side canonical en-US message set
      }
    }
    return JSON.stringify(
      {
        $schema: 'https://locops.dev/schemas/locale-pack.v1.json',
        schemaVersion: 1,
        tag: 'xx-XX',
        flag: 'DE',
        nativeName: 'Native Language Name',
        englishName: 'English Language Name',
        direction: 'ltr',
        metadata: {
          author: 'Community Translator',
          version: '1.0.0',
          notes: 'Starter localization pack generated from canonical en-US messages.',
        },
        messages: enUS,
      },
      null,
      2
    );
  }
}

export const localizationStore = new LocalizationStore();

export function t(key: string, params?: Record<string, string | number>): string {
  const loc = localizationStore.locale;
  const current =
    localizationStore.externalPacks[loc]?.[key] ?? translations[loc as BuiltinLocale]?.[key];
  const fallback = translations['en-US']?.[key];
  const rawText = current ?? fallback ?? key;

  return formatIcuMessage(rawText, params, loc);
}

function classifyRawErrorMessage(raw: string): string | null {
  const lower = raw.toLowerCase();
  if (
    lower.includes('elevation request was cancelled') ||
    lower.includes('cancelled by the user')
  ) {
    return t('errors.UAC_CANCELLED');
  }
  if (
    lower.includes('0x80070005') ||
    lower.includes('access is denied') ||
    lower.includes('access denied') ||
    lower.includes('permission denied') ||
    lower.includes('unauthorized')
  ) {
    return t('errors.PERMISSION_DENIED');
  }
  if (lower.includes('timed out') || lower.includes('timeout')) {
    return t('errors.COMMON_TIMEOUT');
  }
  if (lower.includes('connection refused') || lower.includes('unreachable')) {
    return t('errors.COMMON_CONNECTION_REFUSED');
  }
  return null;
}

/**
 * Formats any caught error (AppError, Error, string, unknown) into an actionable, localized string.
 */
export function formatAppError(err: unknown): string {
  if (isAppError(err)) {
    const rawMatched = err.message ? classifyRawErrorMessage(err.message) : null;
    if (err.code === 'PLATFORM_ERROR' && rawMatched) {
      return rawMatched;
    }
    const key = `errors.${err.code}`;
    const translated = t(key);
    if (translated !== key) {
      return translated;
    }
    return rawMatched ?? err.message ?? t('errors.INTERNAL_ERROR');
  }

  if (err instanceof Error) {
    return classifyRawErrorMessage(err.message) ?? err.message;
  }

  if (typeof err === 'string') {
    return classifyRawErrorMessage(err) ?? err;
  }

  return t('errors.INTERNAL_ERROR');
}

export function formatProbeMessage(probe: {
  is_reachable: boolean;
  latency_ms?: number | null;
  message?: string;
}): string {
  if (probe.is_reachable) {
    return t('routes.probeSuccessDesc', { latency: String(probe.latency_ms ?? 0) });
  }
  const classified = probe.message ? classifyRawErrorMessage(probe.message) : null;
  return classified ?? t('routes.probeFailDesc');
}

export function formatApplyOutcome(outcome: {
  applied: boolean;
  active_routes_count?: number;
  message?: string;
}): string {
  if (outcome.applied) {
    if (typeof outcome.active_routes_count === 'number') {
      return t('routes.applyOutcomeSuccess', {
        count: String(outcome.active_routes_count),
      });
    }
    return t('gateway.configAppliedSuccess');
  }
  if (outcome.message && outcome.message.toLowerCase().includes('rolled back')) {
    return t('routes.applyOutcomeRolledBack');
  }
  return outcome.message ? formatAppError(outcome.message) : t('errors.GATEWAY_ERROR');
}

export function formatRollbackOutcome(outcome: {
  restored: boolean;
  restored_snapshot_id?: string;
  message?: string;
}): string {
  if (outcome.restored) {
    return t('gateway.rollbackOutcomeSuccess', {
      id: (outcome.restored_snapshot_id ?? '').slice(0, 8),
    });
  }
  return t('gateway.rollbackOutcomeFailure');
}

export function formatPackDiagnostic(code: string | undefined, fallback: string): string {
  if (code) {
    const errKey = `errors.${code}`;
    const translated = t(errKey);
    if (translated !== errKey) {
      return translated;
    }
  }
  return classifyRawErrorMessage(fallback) ?? fallback;
}
