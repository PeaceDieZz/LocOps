export type InstallerLocale = 'en' | 'ru';

export type InstallScope = 'current_user' | 'all_users';

export type VersionRelation = 'fresh' | 'upgrade' | 'same' | 'downgrade';

export interface DetectedInstallInfo {
  scope: InstallScope;
  installDir: string;
  version: string | null;
  bundledCaddy: boolean;
  caddyServiceInstalled: boolean;
}

export interface UninstallArtifactsInfo {
  installDir: string;
  isAllUsers: boolean;
  installedVersion: string | null;
  hasAppData: boolean;
  hasCaddyService: boolean;
  hasBundledCaddy: boolean;
  hasFirewallRules: boolean;
  hasUserCaCert: boolean;
  hasMachineCaCert: boolean;
  managedHostsEntries?: number;
}

export interface InstallerContextSnapshot {
  appVersion: string;
  payloadVersion: string | null;
  payloadCaddyVersion: string | null;
  hasPayload: boolean;
  mode: 'install' | 'uninstall';
  osLanguage: InstallerLocale;
  currentUserDefaultDir: string;
  allUsersDefaultDir: string;
  existingInstall: DetectedInstallInfo | null;
  versionRelation: VersionRelation;
  uninstallArtifacts: UninstallArtifactsInfo | null;
}

export interface InstallPlan {
  scope: InstallScope;
  installDir: string;
  installCaddy: boolean;
  installCaddyService: boolean;
  createStartMenuShortcut: boolean;
  createDesktopShortcut: boolean;
  language: InstallerLocale;
}

export interface UninstallPlan {
  installDir: string;
  isAllUsers: boolean;
  removeAppData: boolean;
  removeCaddyService: boolean;
  removeBundledCaddy: boolean;
  removeFirewallRules: boolean;
  revokeLocalCa: boolean;
  removeManagedHostsEntries: boolean;
  language: InstallerLocale;
}

export interface InstallerProgressEvent {
  phase: 'install' | 'uninstall';
  status: 'running' | 'done' | 'error' | 'cancelled';
  step: string;
  percent: number;
  logLine: string | null;
  errorMessage: string | null;
  installDir: string | null;
}
