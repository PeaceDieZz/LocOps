import { invoke } from '@tauri-apps/api/core';
import type {
  BackupExportOutcome,
  BackupExportRequest,
  BackupImportActionRequest,
  BackupImportPreview,
  BackupImportSessionStart,
  BackupRestoreOutcome,
} from '../types/backup';

export async function exportBackupBundleFile(
  request: BackupExportRequest
): Promise<BackupExportOutcome | null> {
  return invoke<BackupExportOutcome | null>('backup_export_bundle_file', { request });
}

export async function selectBackupImportFile(): Promise<BackupImportSessionStart | null> {
  return invoke<BackupImportSessionStart | null>('backup_select_import_file');
}

export async function repreviewBackupImport(
  request: BackupImportActionRequest
): Promise<BackupImportPreview> {
  return invoke<BackupImportPreview>('backup_repreview_import', { request });
}

export async function applyBackupImport(
  request: BackupImportActionRequest
): Promise<BackupRestoreOutcome> {
  return invoke<BackupRestoreOutcome>('backup_apply_import', { request });
}
