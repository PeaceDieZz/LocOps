import { describe, it, expect } from 'vitest';
import { isAppError, type AppError, type ErrorCode, type ErrorCategory } from '../src/types/errors';
import {
  formatAppError,
  formatProbeMessage,
  formatApplyOutcome,
  formatRollbackOutcome,
  formatPackDiagnostic,
  translations,
  localizationStore,
} from '../src/shared/i18n/localizationService.svelte';

describe('Normalized Error Model & Formatting', () => {
  it('correctly validates AppError structure via type-guard', () => {
    const validError: AppError = {
      code: 'ROUTE_CONFLICT',
      message: "Domain 'test.loc' is already registered",
      category: 'domain',
      details: { domain: 'test.loc' },
    };

    expect(isAppError(validError)).toBe(true);
    expect(isAppError({ code: 'INVALID', message: 'test' })).toBe(false);
    expect(isAppError('plain string error')).toBe(false);
    expect(isAppError(null)).toBe(false);
    expect(isAppError(undefined)).toBe(false);
    expect(isAppError(new Error('native js error'))).toBe(false);
  });

  it('formats AppError with localized message for Russian', () => {
    localizationStore.setLocale('ru-RU');

    const error: AppError = {
      code: 'ROUTE_CONFLICT',
      message: 'Route collision fallback message',
      category: 'domain',
    };

    const formatted = formatAppError(error);
    expect(formatted).toBe('Маршрут для данного доменного имени уже зарегистрирован.');
  });

  it('formats AppError with localized message for English', () => {
    localizationStore.setLocale('en-US');

    const error: AppError = {
      code: 'INVALID_DOMAIN_NAME',
      message: 'Invalid domain fallback',
      category: 'domain',
    };

    const formatted = formatAppError(error);
    expect(formatted).toBe('Invalid domain name. Must adhere to standard RFC format.');
  });

  it('falls back to error.message if translation key is missing', () => {
    localizationStore.setLocale('en-US');

    const customError = {
      code: 'FUTURE_CUSTOM_ERROR' as ErrorCode,
      message: 'Custom backend error occurred',
      category: 'internal' as ErrorCategory,
    };

    const formatted = formatAppError(customError);
    expect(formatted).toBe('Custom backend error occurred');
  });

  it('classifies raw OS/network errors cleanly across languages', () => {
    localizationStore.setLocale('en-US');
    expect(formatAppError(new Error('Network timeout'))).toBe(
      translations['en-US']['errors.COMMON_TIMEOUT']
    );
    expect(formatAppError('Access is denied. (0x80070005)')).toBe(
      translations['en-US']['errors.PERMISSION_DENIED']
    );
    expect(formatAppError('tcp connection refused on 127.0.0.1:3000')).toBe(
      translations['en-US']['errors.COMMON_CONNECTION_REFUSED']
    );
    expect(formatAppError('Raw string error')).toBe('Raw string error');
    expect(formatAppError({})).toBe('Internal application error.');

    localizationStore.setLocale('ru-RU');
    expect(
      formatAppError({
        code: 'PLATFORM_ERROR',
        message: 'HRESULT 0x80070005',
        category: 'platform',
      })
    ).toBe(translations['ru-RU']['errors.PERMISSION_DENIED']);
  });

  it('formats probe, apply, rollback, and diagnostic messages via localization', () => {
    localizationStore.setLocale('ru-RU');
    expect(formatProbeMessage({ is_reachable: true, latency_ms: 12 })).toContain('12');
    expect(formatProbeMessage({ is_reachable: false, message: 'Operation timed out' })).toBe(
      translations['ru-RU']['errors.COMMON_TIMEOUT']
    );

    expect(formatApplyOutcome({ applied: true, active_routes_count: 3 })).toContain('3');
    expect(formatApplyOutcome({ applied: true })).toBe(
      translations['ru-RU']['gateway.configAppliedSuccess']
    );
    expect(
      formatApplyOutcome({ applied: false, message: 'Candidate failed; rolled back safely' })
    ).toBe(translations['ru-RU']['routes.applyOutcomeRolledBack']);

    expect(
      formatRollbackOutcome({ restored: true, restored_snapshot_id: 'abcdef123456' })
    ).toContain('abcdef12');
    expect(formatRollbackOutcome({ restored: false })).toBe(
      translations['ru-RU']['gateway.rollbackOutcomeFailure']
    );

    expect(formatPackDiagnostic('INVALID_LOCALE_PACK', 'bad json')).toBe(
      translations['ru-RU']['errors.INVALID_LOCALE_PACK']
    );

    localizationStore.setLocale('en-US');
  });

  it('verifies 100% dictionary symmetry between ru-RU and en-US error and log keys', () => {
    const ruKeys = Object.keys(translations['ru-RU']).sort();
    const enKeys = Object.keys(translations['en-US']).sort();

    expect(ruKeys).toEqual(enKeys);

    // Verify key error codes are translated in both
    const requiredErrorKeys = [
      'errors.INVALID_DOMAIN_NAME',
      'errors.INVALID_UPSTREAM_TARGET',
      'errors.ROUTE_CONFLICT',
      'errors.PROJECT_NOT_FOUND',
      'errors.VALIDATION_FAILED',
      'errors.DATABASE_ERROR',
      'errors.MIGRATION_ERROR',
      'errors.INTERNAL_ERROR',
      'errors.COMMON_TIMEOUT',
      'errors.COMMON_CONNECTION_REFUSED',
      'settings.logs.title',
      'settings.logs.active',
      'settings.logs.size',
    ];

    for (const key of requiredErrorKeys) {
      expect(translations['ru-RU'][key]).toBeDefined();
      expect(translations['en-US'][key]).toBeDefined();
    }
  });
});
