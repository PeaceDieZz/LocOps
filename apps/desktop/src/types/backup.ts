import type { ConfigDiffReport } from './gateway';

export const MIN_BACKUP_PASSPHRASE_LEN = 12;

export interface BackupExportSections {
  include_settings: boolean;
  include_managed_config: boolean;
  include_saved_configs: boolean;
  include_certificates: boolean;
}

export interface BackupExportRequest {
  sections: BackupExportSections;
  include_encrypted_secrets: boolean;
  passphrase: string | null;
}

export interface BackupExportOutcome {
  saved_path: string;
  byte_size: number;
  includes_encrypted_secrets: boolean;
  projects_count: number;
  routes_count: number;
  domains_count: number;
  saved_configs_count: number;
  certificates_count: number;
  encrypted_tls_keys_count: number;
  encrypted_headers_count: number;
}

export type BackupRestoreMode = 'merge' | 'replace';

export interface BackupRestoreSections {
  restore_settings: boolean;
  restore_managed_config: boolean;
  restore_saved_configs: boolean;
  restore_certificates: boolean;
  restore_secrets: boolean;
  apply_to_gateway: boolean;
  restore_firewall_rules: boolean;
}

export type BackupWarningSeverity = 'info' | 'warning' | 'blocking';

export type BackupWarningCode =
  | 'unsupported_schema_version'
  | 'integrity_mismatch'
  | 'cross_platform_migration'
  | 'caddy_binary_path_cleared'
  | 'missing_project_root_path'
  | 'redacted_headers_skipped'
  | 'encrypted_secrets_locked'
  | 'invalid_passphrase'
  | 'certificate_missing_private_key'
  | 'replace_mode_destructive';

export interface BackupCompatibilityWarning {
  severity: BackupWarningSeverity;
  code: BackupWarningCode;
  message: string;
  subject: string | null;
}

export interface BackupConflictItem {
  entity_kind: string;
  identifier: string;
  resolution: string;
  details: string;
  target?: string;
}

export interface BackupSettingsDiffItem {
  field: string;
  before: string;
  after: string;
}

export interface BackupImportPreview {
  schema_version: number;
  app_version: string;
  created_at_epoch_s: number;
  source_platform: string;
  current_platform: string;
  integrity_valid: boolean;
  includes_encrypted_secrets: boolean;
  secrets_locked: boolean;
  secrets_unlocked: boolean;
  unlocked_tls_keys_count: number;
  unlocked_sensitive_headers_count: number;
  has_settings: boolean;
  has_managed_config: boolean;
  has_saved_configs: boolean;
  has_certificates: boolean;
  restore_mode: BackupRestoreMode;
  sections: BackupRestoreSections;
  config_diff: ConfigDiffReport | null;
  settings_diff: BackupSettingsDiffItem[];
  saved_configs_added: number;
  saved_configs_updated: number;
  saved_configs_removed: number;
  certificates_to_import: number;
  firewall_rules_count: number;
  missing_firewall_rules_count: number;
  conflicts: BackupConflictItem[];
  warnings: BackupCompatibilityWarning[];
  can_apply: boolean;
}

export interface BackupImportSessionStart {
  session_id: string;
  file_name: string;
  byte_size: number;
  preview: BackupImportPreview;
}

export interface BackupImportActionRequest {
  session_id: string;
  restore_mode: BackupRestoreMode;
  sections: BackupRestoreSections;
  passphrase: string | null;
}

export interface BackupRestoreOutcome {
  restored: boolean;
  pre_restore_db_backup_path: string | null;
  pre_restore_snapshot_id: string | null;
  settings_restored: boolean;
  projects_restored: number;
  routes_restored: number;
  domains_restored: number;
  saved_configs_restored: number;
  certificates_restored: number;
  secrets_restored: number;
  caddy_applied: boolean;
  rollback_performed: boolean;
  firewall_restored_ports: number[];
  firewall_warning: string | null;
  warnings: BackupCompatibilityWarning[];
  message: string;
}

export function validateBackupPassphraseClient(
  passphrase: string,
  confirm: string
): 'empty' | 'too_short' | 'mismatch' | null {
  if (passphrase.trim().length === 0) return 'empty';
  if (passphrase.length < MIN_BACKUP_PASSPHRASE_LEN) return 'too_short';
  if (passphrase !== confirm) return 'mismatch';
  return null;
}
