import { describe, expect, it } from 'vitest';
import { MESSAGES, formatMessage } from '../src/i18n/messages';
import {
  appendAppFolderIfMissing,
  canConfirmMaintenanceReinstall,
  canSubmitUninstall,
  createSafeDefaultUninstallPlan,
  resolveDefaultInstallDefaults,
  resolveInitialInstallStep,
} from '../src/lib/wizardState';
import type { InstallerContextSnapshot, UninstallArtifactsInfo } from '../src/types/installer';

function extractPlaceholders(value: string): string[] {
  return Array.from(value.matchAll(/\{([a-zA-Z0-9_]+)\}/g))
    .map((m) => m[1] ?? '')
    .sort();
}

describe('Installer Localization & Wizard Invariants', () => {
  it('maintains 100% key and placeholder parity between English and Russian messages', () => {
    const enKeys = Object.keys(MESSAGES.en).sort();
    const ruKeys = Object.keys(MESSAGES.ru).sort();
    expect(ruKeys).toEqual(enKeys);
    for (const key of enKeys) {
      const k = key as keyof typeof MESSAGES.en;
      expect(MESSAGES.ru[k].trim().length).toBeGreaterThan(0);
      expect(extractPlaceholders(MESSAGES.ru[k])).toEqual(extractPlaceholders(MESSAGES.en[k]));
    }
    expect(formatMessage('ru', 'welcome.title', { version: '0.8.4' })).toBe(
      'Добро пожаловать в LocOps v0.8.4'
    );
  });

  it('defaults all destructive uninstall options to unchecked and requires secondary confirmation for AppData', () => {
    const artifacts: UninstallArtifactsInfo = {
      installDir: 'C:\\Program Files\\LocOps',
      isAllUsers: true,
      installedVersion: '0.8.4',
      hasAppData: true,
      hasCaddyService: true,
      hasBundledCaddy: true,
      hasFirewallRules: true,
      hasUserCaCert: true,
      hasMachineCaCert: true,
      managedHostsEntries: 2,
    };
    const plan = createSafeDefaultUninstallPlan(artifacts, 'ru');
    expect(plan.removeAppData).toBe(false);
    expect(plan.removeCaddyService).toBe(false);
    expect(plan.removeBundledCaddy).toBe(false);
    expect(plan.removeFirewallRules).toBe(false);
    expect(plan.revokeLocalCa).toBe(false);
    expect(plan.removeManagedHostsEntries).toBe(false);

    expect(canSubmitUninstall(false, false)).toBe(true);
    expect(canSubmitUninstall(true, false)).toBe(false);
    expect(canSubmitUninstall(true, true)).toBe(true);
  });

  it('routes existing installations directly to maintenance screen and provides safe defaults for fresh installs', () => {
    const freshCtx: InstallerContextSnapshot = {
      appVersion: '0.8.4',
      payloadVersion: '0.8.4',
      payloadCaddyVersion: '2.11.9',
      hasPayload: true,
      mode: 'install',
      osLanguage: 'en',
      currentUserDefaultDir: 'C:\\Users\\Alice\\AppData\\Local\\LocOps',
      allUsersDefaultDir: 'C:\\Program Files\\LocOps',
      existingInstall: null,
      versionRelation: 'fresh',
      uninstallArtifacts: null,
    };
    expect(resolveInitialInstallStep(freshCtx)).toBe('welcome');
    expect(resolveDefaultInstallDefaults(freshCtx)).toEqual({
      scope: 'all_users',
      installDir: 'C:\\Program Files\\LocOps',
      installCaddy: true,
      installCaddyService: true,
    });

    const currentUserExistingCtx: InstallerContextSnapshot = {
      ...freshCtx,
      existingInstall: {
        scope: 'current_user',
        installDir: 'C:\\Users\\Alice\\AppData\\Local\\LocOps',
        version: '0.8.2',
        bundledCaddy: true,
        caddyServiceInstalled: true,
      },
      versionRelation: 'upgrade',
    };
    expect(resolveInitialInstallStep(currentUserExistingCtx)).toBe('maintenance');
    expect(resolveDefaultInstallDefaults(currentUserExistingCtx)).toEqual({
      scope: 'current_user',
      installDir: 'C:\\Users\\Alice\\AppData\\Local\\LocOps',
      installCaddy: true,
      installCaddyService: false,
    });

    const existingCtx: InstallerContextSnapshot = {
      ...freshCtx,
      osLanguage: 'ru',
      existingInstall: {
        scope: 'all_users',
        installDir: 'C:\\Program Files\\LocOps',
        version: '0.8.5',
        bundledCaddy: true,
        caddyServiceInstalled: true,
      },
      versionRelation: 'downgrade',
    };

    expect(resolveInitialInstallStep(existingCtx)).toBe('maintenance');
    expect(resolveDefaultInstallDefaults(existingCtx)).toEqual({
      scope: 'all_users',
      installDir: 'C:\\Program Files\\LocOps',
      installCaddy: true,
      installCaddyService: true,
    });
    expect(canConfirmMaintenanceReinstall(existingCtx, false)).toBe(false);
    expect(canConfirmMaintenanceReinstall(existingCtx, true)).toBe(true);
  });

  it('appends LocOps subfolder to picked custom directories without duplicating existing leaf', () => {
    expect(appendAppFolderIfMissing('D:\\folder\\')).toBe('D:\\folder\\LocOps');
    expect(appendAppFolderIfMissing('D:\\folder')).toBe('D:\\folder\\LocOps');
    expect(appendAppFolderIfMissing('D:\\')).toBe('D:\\LocOps');
    expect(appendAppFolderIfMissing('D:')).toBe('D:\\LocOps');
    expect(appendAppFolderIfMissing('D:\\folder\\LocOps')).toBe('D:\\folder\\LocOps');
    expect(appendAppFolderIfMissing('D:\\folder\\locops\\')).toBe('D:\\folder\\locops');
    expect(appendAppFolderIfMissing('D:/My Apps/Dev')).toBe('D:\\My Apps\\Dev\\LocOps');
    expect(appendAppFolderIfMissing('   ')).toBe('');
  });
});
