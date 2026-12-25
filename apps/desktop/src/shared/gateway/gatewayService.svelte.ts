import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import { settingsService } from '../settings/settingsService.svelte';
import type { CaddyDiscoveryResult, CaddyLifecycleOutcome } from '../../types/gateway';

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

  async selectBinary(): Promise<string | null> {
    return invoke<string | null>('gateway_caddy_select_binary');
  }

  async controlService(
    action: 'start' | 'stop' | 'restart',
    serviceName: string | null,
    customBinaryPath: string | null
  ): Promise<CaddyLifecycleOutcome> {
    const outcome = await invoke<CaddyLifecycleOutcome>(`gateway_caddy_${action}`, {
      serviceName,
      customBinaryPath,
    });
    this.discovery = outcome.discovery;
    return outcome;
  }

  async downloadBundled(
    installService: boolean,
    autoStart: boolean
  ): Promise<CaddyDiscoveryResult> {
    const discoveryResult = await invoke<CaddyDiscoveryResult>('gateway_caddy_download_bundled', {
      installService,
      autoStart,
    });
    this.discovery = discoveryResult;
    return discoveryResult;
  }

  async installService(autoStart: boolean): Promise<CaddyLifecycleOutcome> {
    const outcome = await invoke<CaddyLifecycleOutcome>('gateway_caddy_install_service', {
      autoStart,
    });
    this.discovery = outcome.discovery;
    return outcome;
  }

  async uninstallService(
    serviceName: string | null,
    removeBundledFiles: boolean
  ): Promise<CaddyLifecycleOutcome> {
    const outcome = await invoke<CaddyLifecycleOutcome>('gateway_caddy_uninstall_service', {
      serviceName,
      removeBundledFiles,
    });
    this.discovery = outcome.discovery;
    return outcome;
  }

  async removeBundledFiles(): Promise<boolean> {
    return invoke<boolean>('gateway_caddy_remove_bundled_files');
  }
}

export const gatewayService = new GatewayService();
