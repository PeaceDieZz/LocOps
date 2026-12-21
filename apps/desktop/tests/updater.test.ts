import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { updaterService } from '../src/shared/updater/updaterService.svelte';
import { notificationService } from '../src/shared/notifications/notificationService.svelte';
import { t } from '../src/shared/i18n/localizationService.svelte';
import type { UpdaterStatusInfo } from '../src/types/updater';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

describe('Signed Updater Service Contracts', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updaterService.resetForTest();
    notificationService.toasts = [];
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('loads status cleanly when updater is not configured', async () => {
    const mockStatus: UpdaterStatusInfo = {
      currentVersion: '0.8.4',
      distributionMode: 'installed_custom',
      inPlaceSupported: true,
      configured: false,
      endpointDisplay: null,
      checkOnStartup: false,
      lastCheckedAt: null,
      state: 'not_configured',
      pendingUpdate: null,
    };

    vi.mocked(invoke).mockResolvedValueOnce(mockStatus);
    const result = await updaterService.loadStatus(true);

    expect(invoke).toHaveBeenCalledWith('updater_get_status');
    expect(result?.state).toBe('not_configured');
    expect(updaterService.error).toBeNull();
  });

  it('reports up_to_date with toast on manual check and silent toast only when update exists', async () => {
    const upToDateStatus: UpdaterStatusInfo = {
      currentVersion: '0.8.3',
      distributionMode: 'installed_deb',
      inPlaceSupported: true,
      configured: true,
      endpointDisplay: 'https://releases.locops.dev',
      checkOnStartup: true,
      lastCheckedAt: '2026-12-14T16:00:00Z',
      state: 'up_to_date',
      pendingUpdate: null,
    };

    vi.mocked(invoke).mockResolvedValueOnce(upToDateStatus);
    await updaterService.checkForUpdates(false, true);
    expect(invoke).toHaveBeenCalledWith('updater_check');
    expect(notificationService.toasts).toHaveLength(1);
    expect(notificationService.toasts[0]?.type).toBe('success');

    updaterService.resetForTest();
    notificationService.toasts = [];

    const availableStatus: UpdaterStatusInfo = {
      ...upToDateStatus,
      state: 'update_available',
      pendingUpdate: {
        version: '0.8.4',
        currentVersion: '0.8.3',
        pubDate: '2026-12-14T17:00:00Z',
        notes: 'Signed security release',
        target: 'linux-x86_64-deb',
      },
    };
    vi.mocked(invoke).mockResolvedValueOnce(availableStatus);
    await updaterService.checkForUpdates(true, true);
    expect(notificationService.toasts).toHaveLength(1);
    expect(notificationService.toasts[0]?.type).toBe('info');
    expect(updaterService.status?.pendingUpdate?.version).toBe('0.8.4');
  });

  it('propagates backend refusal when trying to install on unsupported portable package', async () => {
    vi.mocked(invoke).mockRejectedValueOnce({
      code: 'VALIDATION_FAILED',
      category: 'validation',
      message: 'In-place signed updates are disabled for Portable distribution',
    });

    const ok = await updaterService.installPendingUpdate(true);
    expect(ok).toBe(false);
    expect(updaterService.error).toBe(t('errors.VALIDATION_FAILED'));
    expect(notificationService.toasts).toHaveLength(1);
    expect(notificationService.toasts[0]?.type).toBe('error');
  });
});
