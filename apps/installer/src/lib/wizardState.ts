import type {
  InstallerContextSnapshot,
  InstallScope,
  UninstallArtifactsInfo,
  UninstallPlan,
} from '../types/installer';

export type InstallWizardStep =
  'maintenance' | 'welcome' | 'scope' | 'components' | 'progress' | 'finish';

export function resolveInitialInstallStep(ctx: InstallerContextSnapshot): InstallWizardStep {
  return ctx.existingInstall ? 'maintenance' : 'welcome';
}

export function resolveDefaultInstallDefaults(ctx: InstallerContextSnapshot): {
  scope: InstallScope;
  installDir: string;
  installCaddy: boolean;
  installCaddyService: boolean;
} {
  if (ctx.existingInstall) {
    const scope = ctx.existingInstall.scope;
    const installCaddy = ctx.existingInstall.bundledCaddy;
    const installCaddyService =
      scope === 'all_users' && installCaddy && ctx.existingInstall.caddyServiceInstalled;
    return {
      scope,
      installDir: ctx.existingInstall.installDir,
      installCaddy,
      installCaddyService,
    };
  }
  return {
    scope: 'all_users',
    installDir: ctx.allUsersDefaultDir,
    installCaddy: true,
    installCaddyService: true,
  };
}

export function createSafeDefaultUninstallPlan(
  artifacts: UninstallArtifactsInfo,
  language: 'en' | 'ru'
): UninstallPlan {
  // Data-preservation invariant: all destructive options MUST default to false.
  return {
    installDir: artifacts.installDir,
    isAllUsers: artifacts.isAllUsers,
    removeAppData: false,
    removeCaddyService: false,
    removeBundledCaddy: false,
    removeFirewallRules: false,
    revokeLocalCa: false,
    removeManagedHostsEntries: (artifacts.managedHostsEntries ?? 0) > 0,
    language,
  };
}

export function canSubmitUninstall(
  removeAppData: boolean,
  appDataDeleteConfirmed: boolean
): boolean {
  return !removeAppData || appDataDeleteConfirmed;
}

export function appendAppFolderIfMissing(pickedPath: string, appFolder = 'LocOps'): string {
  const trimmed = pickedPath.trim();
  if (!trimmed) return '';

  const normalized = trimmed.replace(/\//g, '\\').replace(/\\+$/, '');
  if (/^[A-Za-z]:$/.test(normalized)) {
    return `${normalized}\\${appFolder}`;
  }
  if (!normalized) {
    return `\\${appFolder}`;
  }

  const segments = normalized.split('\\').filter(Boolean);
  const lastSegment = segments.at(-1) ?? '';
  if (lastSegment.toLowerCase() === appFolder.toLowerCase()) {
    return normalized;
  }

  return `${normalized}\\${appFolder}`;
}

export function canConfirmMaintenanceReinstall(
  ctx: InstallerContextSnapshot,
  downgradeAcknowledged: boolean
): boolean {
  if (ctx.versionRelation === 'downgrade' && !downgradeAcknowledged) {
    return false;
  }
  return true;
}
