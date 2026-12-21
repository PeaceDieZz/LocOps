import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import {
  settingsService,
  readLegacyLocalStorageSettings,
  DEFAULT_APP_SETTINGS,
} from '../src/shared/settings/settingsService.svelte';
import { notificationService } from '../src/shared/notifications/notificationService.svelte';
import type { AppSettings, StorageHealthInfo } from '../src/types/settings';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

function installMockLocalStorage(): void {
  const backing = new Map<string, string>();
  const mockStorage: Storage = {
    get length() {
      return backing.size;
    },
    clear() {
      backing.clear();
    },
    getItem(key: string) {
      return backing.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(backing.keys())[index] ?? null;
    },
    removeItem(key: string) {
      backing.delete(key);
    },
    setItem(key: string, value: string) {
      backing.set(key, String(value));
    },
  };
  Object.defineProperty(globalThis, 'window', {
    value: { localStorage: mockStorage },
    configurable: true,
    writable: true,
  });
}

describe('Versioned Settings & Storage Recovery Service', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    installMockLocalStorage();
    settingsService.settings = { ...DEFAULT_APP_SETTINGS };
    settingsService.storageHealth = null;
    settingsService.recoveryError = null;
  });

  afterEach(() => {
    Reflect.deleteProperty(globalThis, 'window');
  });

  it('extracts legacy localStorage values cleanly', () => {
    window.localStorage.setItem('locops_theme_preference', 'obsidian');
    window.localStorage.setItem('locops_density_preference', 'compact');
    window.localStorage.setItem('locops_caddy_custom_binary', '/usr/bin/caddy');
    window.localStorage.setItem(
      'locops_notification_settings',
      JSON.stringify({ enabled: true, desktopAlerts: false })
    );

    const legacy = readLegacyLocalStorageSettings();
    expect(legacy.themeId).toBe('obsidian');
    expect(legacy.density).toBe('compact');
    expect(legacy.caddyBinaryPath).toBe('/usr/bin/caddy');
    expect(legacy.notifications?.desktopAlerts).toBe(false);
    expect(legacy.notifications?.gatewayEvents).toBe(true);
  });

  it('migrates legacy settings on initialize and persists updates via IPC', async () => {
    window.localStorage.setItem('locops_theme_preference', 'slate-night');
    const mockSettings: AppSettings = {
      ...DEFAULT_APP_SETTINGS,
      themeId: 'slate-night',
      density: 'compact',
    };

    vi.mocked(invoke).mockResolvedValueOnce(mockSettings);
    const loaded = await settingsService.initialize(true);
    expect(invoke).toHaveBeenCalledWith('settings_import_legacy', {
      legacy: { themeId: 'slate-night' },
    });
    expect(loaded.density).toBe('compact');

    const updated: AppSettings = { ...loaded, minimizeToTray: false };
    vi.mocked(invoke).mockResolvedValueOnce(updated);
    const saved = await settingsService.updateSettings(updated, true);
    expect(invoke).toHaveBeenCalledWith('settings_update', { settings: updated });
    expect(saved.minimizeToTray).toBe(false);
  });

  it('detects corrupt DB health and transitions to ready after backup restore', async () => {
    const failedHealth: StorageHealthInfo = {
      ready: false,
      dbPath: '/data/locops.db',
      errorMessage: 'Corrupt header',
      availableBackups: ['pre-migration-v4.db'],
    };
    const recoveredHealth: StorageHealthInfo = {
      ready: true,
      dbPath: '/data/locops.db',
      errorMessage: null,
      availableBackups: ['pre-migration-v4.db'],
    };

    vi.mocked(invoke).mockResolvedValueOnce(failedHealth);
    const initial = await settingsService.checkStorageHealth(true);
    expect(initial.ready).toBe(false);
    expect(initial.availableBackups).toHaveLength(1);

    vi.mocked(invoke).mockResolvedValueOnce(recoveredHealth);
    const restored = await settingsService.restoreLatestBackup();
    expect(invoke).toHaveBeenCalledWith('storage_restore_latest_backup');
    expect(restored.ready).toBe(true);
    expect(settingsService.storageHealth?.ready).toBe(true);
  });

  it('patchSettings deep-merges notification fields without clobbering sibling preferences', async () => {
    const initial: AppSettings = {
      ...DEFAULT_APP_SETTINGS,
      locale: 'ru-RU',
      themeId: 'dracula',
      notifications: {
        enabled: true,
        desktopAlerts: true,
        gatewayEvents: true,
        projectEvents: true,
        certificateExpiry: false,
      },
    };
    settingsService.settings = initial;

    const expected: AppSettings = {
      ...initial,
      notifications: {
        ...initial.notifications,
        desktopAlerts: false,
      },
    };
    vi.mocked(invoke).mockResolvedValueOnce(expected);

    const saved = await settingsService.patchSettings(
      { notifications: { desktopAlerts: false } },
      true
    );

    expect(invoke).toHaveBeenCalledWith('settings_update', { settings: expected });
    expect(saved.locale).toBe('ru-RU');
    expect(saved.themeId).toBe('dracula');
    expect(saved.notifications.certificateExpiry).toBe(false);
    expect(saved.notifications.desktopAlerts).toBe(false);
  });

  it('notificationService.hydrateFromAppSettings syncs AppSettings cleanly', () => {
    notificationService.hydrateFromAppSettings({
      ...DEFAULT_APP_SETTINGS,
      minimizeToTray: false,
      notifications: {
        enabled: true,
        desktopAlerts: false,
        gatewayEvents: false,
        projectEvents: true,
        certificateExpiry: true,
      },
    });

    expect(notificationService.settings.minimize_to_tray).toBe(false);
    expect(notificationService.settings.enable_desktop_notifications).toBe(false);
    expect(notificationService.settings.notify_gateway_status).toBe(false);
  });

  it('patchSettings preserves previous valid settings when backend rejects update', async () => {
    const initial: AppSettings = {
      ...DEFAULT_APP_SETTINGS,
      locale: 'ru-RU',
      caddyBinaryPath: 'C:\\tools\\caddy.exe',
    };
    settingsService.settings = initial;

    vi.mocked(invoke).mockRejectedValueOnce({
      code: 'VALIDATION_INVALID_INPUT',
      category: 'validation',
      messageKey: 'errors.validation.invalid_input',
      message: 'Caddy binary must exist',
      retryable: false,
      context: {},
    });

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const returned = await settingsService.patchSettings(
        { caddyBinaryPath: 'C:\\missing\\caddy.exe' },
        true
      );
      expect(returned).toEqual(initial);
      expect(settingsService.settings).toEqual(initial);
      expect(settingsService.settings.caddyBinaryPath).toBe('C:\\tools\\caddy.exe');
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('restoreLatestBackup and reinitializeFresh set recoveryError and clear isRecovering on failure', async () => {
    vi.mocked(invoke).mockRejectedValueOnce({
      code: 'STORAGE_ERROR',
      category: 'storage',
      messageKey: 'errors.storage.backup_corrupt',
      message: 'Backup verification failed',
      retryable: false,
      context: {},
    });

    await expect(settingsService.restoreLatestBackup()).rejects.toBeDefined();
    expect(settingsService.isRecovering).toBe(false);
    expect(settingsService.recoveryError).toBeTruthy();

    vi.mocked(invoke).mockRejectedValueOnce(new Error('Disk full'));
    await expect(settingsService.reinitializeFresh()).rejects.toThrow('Disk full');
    expect(settingsService.isRecovering).toBe(false);
    expect(settingsService.recoveryError).toBeTruthy();
  });

  it('uses schemaVersion 2 with default backupRetentionCount and patches retention via IPC', async () => {
    expect(DEFAULT_APP_SETTINGS.schemaVersion).toBe(2);
    expect(DEFAULT_APP_SETTINGS.backupRetentionCount).toBe(20);

    const expected: AppSettings = {
      ...DEFAULT_APP_SETTINGS,
      backupRetentionCount: 50,
    };
    vi.mocked(invoke).mockResolvedValueOnce(expected);

    const saved = await settingsService.patchSettings({ backupRetentionCount: 50 }, true);
    expect(invoke).toHaveBeenCalledWith('settings_update', { settings: expected });
    expect(saved.schemaVersion).toBe(2);
    expect(saved.backupRetentionCount).toBe(50);
  });
});
