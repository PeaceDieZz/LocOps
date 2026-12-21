import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  InstallerContextSnapshot,
  InstallerLocale,
  InstallerProgressEvent,
  InstallPlan,
  UninstallPlan,
} from '../types/installer';

export async function getInstallerContext(): Promise<InstallerContextSnapshot> {
  return invoke<InstallerContextSnapshot>('installer_get_context');
}

export async function showInstallerWindow(): Promise<void> {
  return invoke<void>('installer_show_window');
}

export async function pickInstallDirectory(initialDir?: string): Promise<string | null> {
  return invoke<string | null>('installer_pick_directory', {
    initialDir: initialDir ?? null,
  });
}

export async function validateInstallPath(
  path: string,
  language: InstallerLocale = 'en'
): Promise<string> {
  return invoke<string>('installer_validate_path', { path, language });
}

export async function runInstall(plan: InstallPlan): Promise<void> {
  return invoke<void>('installer_run_install', { plan });
}

export async function runUninstall(plan: UninstallPlan): Promise<void> {
  return invoke<void>('installer_run_uninstall', { plan });
}

export async function launchInstalledApp(
  installDir: string,
  language: InstallerLocale = 'en'
): Promise<void> {
  return invoke<void>('installer_launch_app', { installDir, language });
}

export async function minimizeInstallerWindow(): Promise<void> {
  return invoke<void>('installer_minimize');
}

export async function closeInstallerWindow(): Promise<void> {
  return invoke<void>('installer_close');
}

export async function listenInstallerProgress(
  handler: (event: InstallerProgressEvent) => void
): Promise<UnlistenFn> {
  return listen<InstallerProgressEvent>('installer://progress', (ev) => {
    handler(ev.payload);
  });
}
