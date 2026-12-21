import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import { settingsService } from '../settings/settingsService.svelte';
import type { CaddyDiscoveryResult } from '../../types/gateway';

export const STORAGE_KEY_CUSTOM_BINARY = 'locops_caddy_custom_binary';

class GatewayService {
  discovery = $state<CaddyDiscoveryResult | null>(null);
  isLoading = $state(false);
  error = $state<string | null>(null);
  private initialized = false;

  async init(forceRefresh = false): Promise<void> {
    if (this.initialized && !forceRefresh) return;
    this.initialized = true;
    await this.refresh();
  }

  async refresh(overridePath?: string): Promise<void> {
    this.isLoading = true;
    try {
      const savedPath =
        overridePath !== undefined ? overridePath : settingsService.settings.caddyBinaryPath;
      const activePath = savedPath && savedPath.trim() !== '' ? savedPath.trim() : null;

      this.discovery = await invoke<CaddyDiscoveryResult>('gateway_caddy_discover', {
        customBinaryPath: activePath,
      });
      this.error = null;
    } catch (err: unknown) {
      this.error = formatAppError(err);
    } finally {
      this.isLoading = false;
    }
  }

  setDiscovery(result: CaddyDiscoveryResult): void {
    this.discovery = result;
  }
}

export const gatewayService = new GatewayService();
