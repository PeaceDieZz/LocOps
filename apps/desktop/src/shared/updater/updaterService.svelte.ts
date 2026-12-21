import { invoke } from '@tauri-apps/api/core';
import { formatAppError, t } from '../i18n/localizationService.svelte';
import { notificationService } from '../notifications/notificationService.svelte';
import type { UpdateDownloadProgress, UpdaterStatusInfo } from '../../types/updater';

function hasTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

class UpdaterService {
  status = $state<UpdaterStatusInfo | null>(null);
  checking = $state(false);
  installing = $state(false);
  progress = $state<UpdateDownloadProgress | null>(null);
  error = $state<string | null>(null);
  private unlistenProgress: (() => void) | null = null;
  private startupChecked = false;

  async loadStatus(forceTauriCall = false): Promise<UpdaterStatusInfo | null> {
    if (!forceTauriCall && !hasTauriRuntime()) {
      return this.status;
    }
    try {
      const info = await invoke<UpdaterStatusInfo>('updater_get_status');
      this.status = info;
      return info;
    } catch (err) {
      this.error = formatAppError(err);
      return this.status;
    }
  }

  async checkForUpdates(silent = false, forceTauriCall = false): Promise<UpdaterStatusInfo | null> {
    if (this.checking || this.installing) {
      return this.status;
    }
    if (!forceTauriCall && !hasTauriRuntime()) {
      return this.status;
    }
    if (silent && this.startupChecked) {
      return this.status;
    }
    if (silent) {
      this.startupChecked = true;
    }

    this.checking = true;
    this.error = null;
    try {
      const info = await invoke<UpdaterStatusInfo>('updater_check');
      this.status = info;

      if (info.state === 'update_available' && info.pendingUpdate) {
        if (silent) {
          notificationService.info(
            t('settings.updates.availableToastTitle'),
            t('settings.updates.availableToastDesc', {
              version: info.pendingUpdate.version,
            })
          );
        }
      } else if (!silent && info.state === 'up_to_date') {
        notificationService.success(
          t('settings.updates.upToDateTitle'),
          t('settings.updates.upToDateDesc', {
            version: info.currentVersion,
          })
        );
      }

      return info;
    } catch (err) {
      const msg = formatAppError(err);
      this.error = msg;
      if (!silent) {
        notificationService.error(t('settings.updates.checkFailedTitle'), msg);
      }
      return this.status;
    } finally {
      this.checking = false;
    }
  }

  async installPendingUpdate(forceTauriCall = false): Promise<boolean> {
    if (this.installing || this.checking) {
      return false;
    }
    if (!forceTauriCall && !hasTauriRuntime()) {
      return false;
    }

    this.installing = true;
    this.error = null;
    this.progress = null;

    if (hasTauriRuntime() && !this.unlistenProgress) {
      const { listen } = await import('@tauri-apps/api/event');
      this.unlistenProgress = await listen<UpdateDownloadProgress>(
        'updater://progress',
        (event) => {
          if (event.payload) {
            this.progress = event.payload;
          }
        }
      );
    }

    try {
      await invoke<void>('updater_install');
      return true;
    } catch (err) {
      const msg = formatAppError(err);
      this.error = msg;
      notificationService.error(t('settings.updates.installFailedTitle'), msg);
      return false;
    } finally {
      this.installing = false;
    }
  }

  resetForTest(): void {
    this.status = null;
    this.checking = false;
    this.installing = false;
    this.progress = null;
    this.error = null;
    this.startupChecked = false;
    this.unlistenProgress?.();
    this.unlistenProgress = null;
  }
}

export const updaterService = new UpdaterService();
