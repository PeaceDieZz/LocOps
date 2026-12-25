import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import { DEFAULT_THEME_ID } from '../theme/themeService.svelte';
import type { AppPathsInfo, LogInfo, StorageInfo } from '../../types/domain';
import type { PlatformCapabilities } from '../../types/platform';
import type {
  AppSettings,
  PartialLegacySettings,
  PersistedNotificationSettings,
  StorageHealthInfo,
} from '../../types/settings';

export type AppSettingsPatch = Partial<Omit<AppSettings, 'notifications'>> & {
  notifications?: Partial<PersistedNotificationSettings>;
};

const LEGACY_KEYS = {
  theme: 'locops_theme_preference',
  density: 'locops_density_preference',
  notifications: 'locops_notification_settings',
  caddyBinary: 'locops_caddy_custom_binary',
} as const;

export const DEFAULT_APP_SETTINGS: AppSettings = {
  schemaVersion: 2,
  locale: 'en-US',
  themeId: DEFAULT_THEME_ID,
  density: 'comfortable',
  minimizeToTray: true,
  caddyBinaryPath: null,
  notifications: {
    enabled: true,
    desktopAlerts: true,
    gatewayEvents: true,
    projectEvents: true,
    certificateExpiry: true,
  },
  backupRetentionCount: 20,
  checkUpdatesOnStartup: false,
};

function hasTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/**
 * Extracts legacy `localStorage` preferences non-destructively for one-time
 * migration into `<app_config_dir>/settings.json`.
 */
export function readLegacyLocalStorageSettings(): PartialLegacySettings {
  if (typeof window === 'undefined' || typeof window.localStorage === 'undefined') {
    return {};
  }

  const legacy: PartialLegacySettings = {};
  try {
    const themeId = window.localStorage.getItem(LEGACY_KEYS.theme);
    if (themeId && themeId.trim().length > 0) {
      legacy.themeId = themeId.trim();
    }

    const density = window.localStorage.getItem(LEGACY_KEYS.density);
    if (density && density.trim().length > 0) {
      legacy.density = density.trim();
    }

    const caddyBinary = window.localStorage.getItem(LEGACY_KEYS.caddyBinary);
    if (caddyBinary && caddyBinary.trim().length > 0) {
      legacy.caddyBinaryPath = caddyBinary.trim();
    }

    const rawNotifs = window.localStorage.getItem(LEGACY_KEYS.notifications);
    if (rawNotifs) {
      const parsed = JSON.parse(rawNotifs) as Partial<PersistedNotificationSettings> & {
        enable_desktop_notifications?: boolean;
        notify_gateway_status?: boolean;
        notify_project_events?: boolean;
      };
      if (parsed && typeof parsed === 'object') {
        const notifications: Partial<PersistedNotificationSettings> = {
          enabled: parsed.enabled ?? true,
          desktopAlerts: parsed.desktopAlerts ?? parsed.enable_desktop_notifications ?? true,
          gatewayEvents: parsed.gatewayEvents ?? parsed.notify_gateway_status ?? true,
          certificateExpiry: parsed.certificateExpiry ?? true,
        };
        const projectEvents = parsed.projectEvents ?? parsed.notify_project_events;
        if (projectEvents !== undefined) {
          notifications.projectEvents = projectEvents;
        }
        legacy.notifications = notifications;
      }
    }
  } catch {
    // Ignore storage read/JSON parse failures during legacy inspection
  }

  return legacy;
}

class SettingsService {
  settings = $state<AppSettings>({ ...DEFAULT_APP_SETTINGS });
  storageHealth = $state<StorageHealthInfo | null>(null);
  isRecovering = $state(false);
  recoveryError = $state<string | null>(null);

  async initialize(forceTauriCall = false): Promise<AppSettings> {
    if (!forceTauriCall && !hasTauriRuntime()) {
      return this.settings;
    }
    try {
      const legacy = readLegacyLocalStorageSettings();
      const loaded = await invoke<AppSettings>('settings_import_legacy', { legacy });
      this.settings = loaded;
      return loaded;
    } catch {
      return this.settings;
    }
  }

  async reload(forceTauriCall = false): Promise<AppSettings> {
    if (!forceTauriCall && !hasTauriRuntime()) {
      return this.settings;
    }
    const loaded = await invoke<AppSettings>('settings_get');
    this.settings = loaded;
    return loaded;
  }

  applyExternalUpdate(updated: AppSettings): void {
    this.settings = updated;
  }

  async updateSettings(next: AppSettings, forceTauriCall = false): Promise<AppSettings> {
    if (!forceTauriCall && !hasTauriRuntime()) {
      this.settings = next;
      return this.settings;
    }
    const saved = await invoke<AppSettings>('settings_update', { settings: next });
    this.settings = saved;
    if (hasTauriRuntime()) {
      void import('@tauri-apps/api/event')
        .then(({ emit }) => emit('locops://settings-updated', saved))
        .catch(() => {});
    }
    return saved;
  }

  async patchSettings(patch: AppSettingsPatch, forceTauriCall = false): Promise<AppSettings> {
    const next: AppSettings = {
      ...this.settings,
      ...patch,
      notifications: {
        ...this.settings.notifications,
        ...patch.notifications,
      },
    };
    try {
      return await this.updateSettings(next, forceTauriCall);
    } catch (err) {
      console.warn('Failed to persist settings patch:', err);
      return this.settings;
    }
  }

  async checkStorageHealth(forceTauriCall = false): Promise<StorageHealthInfo> {
    if (!forceTauriCall && !hasTauriRuntime()) {
      const fallback: StorageHealthInfo = {
        ready: true,
        dbPath: '',
        errorMessage: null,
        availableBackups: [],
      };
      this.storageHealth = fallback;
      return fallback;
    }
    const info = await invoke<StorageHealthInfo>('storage_get_health');
    this.storageHealth = info;
    return info;
  }

  async restoreLatestBackup(): Promise<StorageHealthInfo> {
    this.isRecovering = true;
    this.recoveryError = null;
    try {
      const info = await invoke<StorageHealthInfo>('storage_restore_latest_backup');
      this.storageHealth = info;
      return info;
    } catch (err) {
      this.recoveryError = formatAppError(err);
      throw err;
    } finally {
      this.isRecovering = false;
    }
  }

  async reinitializeFresh(): Promise<StorageHealthInfo> {
    this.isRecovering = true;
    this.recoveryError = null;
    try {
      const info = await invoke<StorageHealthInfo>('storage_reinitialize_fresh');
      this.storageHealth = info;
      return info;
    } catch (err) {
      this.recoveryError = formatAppError(err);
      throw err;
    } finally {
      this.isRecovering = false;
    }
  }

  async getAppVersion(): Promise<string> {
    return invoke<string>('get_app_version');
  }

  async getAppPaths(): Promise<AppPathsInfo> {
    return invoke<AppPathsInfo>('app_get_paths');
  }

  async getPlatformCapabilities(): Promise<PlatformCapabilities> {
    return invoke<PlatformCapabilities>('platform_get_capabilities');
  }

  async getStorageStats(): Promise<StorageInfo> {
    return invoke<StorageInfo>('storage_get_stats');
  }

  async getLoggingInfo(): Promise<LogInfo> {
    return invoke<LogInfo>('logging_get_info');
  }

  async getRecentLogs(limit = 100): Promise<string[]> {
    return invoke<string[]>('logging_get_recent_logs', { limit });
  }
}

export const settingsService = new SettingsService();
