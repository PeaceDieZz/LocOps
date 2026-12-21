export interface PersistedNotificationSettings {
  enabled: boolean;
  desktopAlerts: boolean;
  gatewayEvents: boolean;
  projectEvents?: boolean;
  certificateExpiry: boolean;
}

export interface AppSettings {
  schemaVersion: number;
  locale: string;
  themeId: string;
  density: string;
  minimizeToTray: boolean;
  caddyBinaryPath: string | null;
  notifications: PersistedNotificationSettings;
  backupRetentionCount: number;
  checkUpdatesOnStartup?: boolean;
}

export interface PartialLegacySettings {
  locale?: string;
  themeId?: string;
  density?: string;
  minimizeToTray?: boolean;
  caddyBinaryPath?: string | null;
  notifications?: Partial<PersistedNotificationSettings>;
  checkUpdatesOnStartup?: boolean;
}

export interface StorageHealthInfo {
  ready: boolean;
  dbPath: string;
  errorMessage: string | null;
  availableBackups: string[];
}
