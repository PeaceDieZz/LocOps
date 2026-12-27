import type { IconName } from './tokens';

/**
 * Navigation View identifiers supported by the LocOps desktop shell.
 */
export type NavigationView = 'projects' | 'routes' | 'gateway' | 'ports' | 'docker' | 'settings';

export type SettingsTab = 'appearance' | 'localization' | 'system' | 'storage' | 'diagnostics';

export interface SettingsSubItem {
  id: SettingsTab;
  labelKey: string;
  icon?: IconName;
}

export interface NavigationItem {
  id: NavigationView;
  labelKey: string;
  icon: IconName;
  shortcutHint: string;
}

export interface TrayOpenedPayload {
  mainVisible: boolean;
  minimizeToTray: boolean;
}
