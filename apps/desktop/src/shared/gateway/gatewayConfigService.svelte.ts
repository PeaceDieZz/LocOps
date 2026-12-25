import { invoke } from '@tauri-apps/api/core';
import type {
  ApplyOutcome,
  CaddyConfigImportPreview,
  CaddyConfigInspection,
  CaddyConfigSourceFormat,
  ConfigConversionResult,
  ConfigDiffReport,
  GatewayConfigSnapshotEntry,
  GatewayConfigSnapshotSummary,
  SavedConfigEntry,
  SavedConfigSummary,
  SnapshotRollbackOutcome,
} from '../../types/gateway';

class GatewayConfigService {
  async listSavedConfigs(): Promise<SavedConfigSummary[]> {
    return invoke<SavedConfigSummary[]>('gateway_list_saved_configs');
  }

  async getSavedConfig(configId: string): Promise<SavedConfigEntry> {
    return invoke<SavedConfigEntry>('gateway_get_saved_config', { configId });
  }

  async saveConfig(payload: {
    name: string;
    description: string | null;
    sourceKind: 'current' | 'custom';
    sourceFormat: CaddyConfigSourceFormat;
    rawContent: string | null;
  }): Promise<SavedConfigEntry> {
    return invoke<SavedConfigEntry>('gateway_save_config', payload);
  }

  async applySavedConfig(configId: string): Promise<SnapshotRollbackOutcome> {
    return invoke<SnapshotRollbackOutcome>('gateway_apply_saved_config', { configId });
  }

  async deleteSavedConfig(configId: string): Promise<boolean> {
    return invoke<boolean>('gateway_delete_saved_config', { configId });
  }

  async listConfigSnapshots(limit = 50): Promise<GatewayConfigSnapshotSummary[]> {
    return invoke<GatewayConfigSnapshotSummary[]>('gateway_list_config_snapshots', { limit });
  }

  async getConfigSnapshot(snapshotId: string): Promise<GatewayConfigSnapshotEntry> {
    return invoke<GatewayConfigSnapshotEntry>('gateway_get_config_snapshot', { snapshotId });
  }

  async createConfigCheckpoint(
    label: string | null,
    note: string | null
  ): Promise<GatewayConfigSnapshotEntry> {
    return invoke<GatewayConfigSnapshotEntry>('gateway_create_config_checkpoint', { label, note });
  }

  async updateSnapshotMetadata(
    snapshotId: string,
    label: string | null,
    note: string | null
  ): Promise<GatewayConfigSnapshotEntry> {
    return invoke<GatewayConfigSnapshotEntry>('gateway_update_snapshot_metadata', {
      snapshotId,
      label,
      note,
    });
  }

  async rollbackToSnapshot(
    snapshotId: string,
    createCheckpoint: boolean,
    restoreFirewallRules: boolean
  ): Promise<SnapshotRollbackOutcome> {
    return invoke<SnapshotRollbackOutcome>('gateway_rollback_to_snapshot', {
      snapshotId,
      createCheckpoint,
      restoreFirewallRules,
    });
  }

  async deleteConfigSnapshot(snapshotId: string): Promise<boolean> {
    return invoke<boolean>('gateway_delete_config_snapshot', { snapshotId });
  }

  async diffConfigSnapshots(
    baseSnapshotId: string | null,
    targetSnapshotId: string | null
  ): Promise<ConfigDiffReport> {
    return invoke<ConfigDiffReport>('gateway_diff_config_snapshots', {
      baseSnapshotId,
      targetSnapshotId,
    });
  }

  async inspectConfig(rawCaddyfile: string | null = null): Promise<CaddyConfigInspection> {
    if (rawCaddyfile === null) {
      return invoke<CaddyConfigInspection>('gateway_caddy_inspect_config');
    }
    return invoke<CaddyConfigInspection>('gateway_caddy_inspect_config', { rawCaddyfile });
  }

  async convertConfigFormat(
    content: string,
    fromFormat: CaddyConfigSourceFormat,
    toFormat: CaddyConfigSourceFormat
  ): Promise<ConfigConversionResult> {
    return invoke<ConfigConversionResult>('gateway_convert_config_format', {
      content,
      fromFormat,
      toFormat,
    });
  }

  async previewImport(
    content: string,
    format: CaddyConfigSourceFormat
  ): Promise<CaddyConfigImportPreview> {
    return invoke<CaddyConfigImportPreview>('gateway_caddy_import_preview', { content, format });
  }

  async applyImport(preview: CaddyConfigImportPreview): Promise<ApplyOutcome> {
    return invoke<ApplyOutcome>('gateway_caddy_apply_import', { preview });
  }
}

export const gatewayConfigService = new GatewayConfigService();
