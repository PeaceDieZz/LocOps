<script lang="ts">
  import { formatAppError, t } from '../i18n/localizationService.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { exportBackupBundleFile, selectBackupImportFile } from '../../api/backup';
  import { Badge, Button, Card, Checkbox, Icon, Input, Switch, Tooltip } from '../ui';
  import BackupImportModal from './BackupImportModal.svelte';
  import {
    MIN_BACKUP_PASSPHRASE_LEN,
    validateBackupPassphraseClient,
    type BackupExportOutcome,
    type BackupExportSections,
    type BackupImportSessionStart,
    type BackupRestoreOutcome,
  } from '../../types/backup';

  interface Props {
    onRestored?: (outcome: BackupRestoreOutcome) => void;
  }

  let { onRestored }: Props = $props();

  let exportSections = $state<BackupExportSections>({
    include_settings: true,
    include_managed_config: true,
    include_saved_configs: true,
    include_certificates: true,
  });

  let includeEncryptedSecrets = $state(false);
  let passphrase = $state('');
  let confirmPassphrase = $state('');
  let showPassphrase = $state(false);

  let isExporting = $state(false);
  let isPickingImport = $state(false);
  let exportError = $state<string | null>(null);
  let importError = $state<string | null>(null);
  let lastExportOutcome = $state<BackupExportOutcome | null>(null);
  let lastRestoreOutcome = $state<BackupRestoreOutcome | null>(null);

  let activeImportSession = $state<BackupImportSessionStart | null>(null);
  let isImportModalOpen = $state(false);

  const anyExportSectionSelected = $derived(
    exportSections.include_settings ||
      exportSections.include_managed_config ||
      exportSections.include_saved_configs ||
      exportSections.include_certificates
  );

  const passphraseStatus = $derived.by(() => {
    if (!includeEncryptedSecrets) return null;
    return validateBackupPassphraseClient(passphrase, confirmPassphrase);
  });

  const canExport = $derived(anyExportSectionSelected && !isExporting && passphraseStatus === null);

  function formatBytes(bytes: number): string {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function handleExport(): Promise<void> {
    if (!canExport) return;
    isExporting = true;
    exportError = null;
    try {
      const result = await exportBackupBundleFile({
        sections: { ...exportSections },
        include_encrypted_secrets: includeEncryptedSecrets,
        passphrase: includeEncryptedSecrets ? passphrase : null,
      });
      if (result) {
        lastExportOutcome = result;
        passphrase = '';
        confirmPassphrase = '';
        notificationService.success(
          t('settings.backup.exportSuccessTitle'),
          t('settings.backup.exportSuccessDesc', { size: formatBytes(result.byte_size) })
        );
      }
    } catch (err) {
      exportError = formatAppError(err);
      notificationService.error(t('settings.backup.exportErrorTitle'), exportError);
    } finally {
      isExporting = false;
    }
  }

  async function handleSelectImport(): Promise<void> {
    if (isPickingImport) return;
    isPickingImport = true;
    importError = null;
    try {
      const session = await selectBackupImportFile();
      if (session) {
        activeImportSession = session;
        isImportModalOpen = true;
      }
    } catch (err) {
      importError = formatAppError(err);
      notificationService.error(t('settings.backup.importErrorTitle'), importError);
    } finally {
      isPickingImport = false;
    }
  }

  function handleRestoreCompleted(outcome: BackupRestoreOutcome): void {
    lastRestoreOutcome = outcome;
    onRestored?.(outcome);
  }
</script>

<section class="flex flex-col gap-4" data-testid="backup-settings-panel">
  <div class="flex flex-col gap-1">
    <h3 class="m-0 text-sm font-semibold text-foreground">{t('settings.backup.title')}</h3>
    <p class="m-0 text-xs text-muted-fg">{t('settings.backup.description')}</p>
  </div>

  <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
    <!-- Export Card -->
    <Card>
      <div class="flex h-full flex-col justify-between gap-4">
        <div class="flex flex-col gap-3">
          <div class="flex items-start justify-between gap-2">
            <div class="flex items-center gap-2">
              <div
                class="flex size-8 items-center justify-center rounded-[var(--radius-sm)] bg-accent-subtle text-accent"
              >
                <Icon name="download" size={16} />
              </div>
              <div class="flex flex-col">
                <span class="text-[13px] font-semibold text-foreground">
                  {t('settings.backup.exportCardTitle')}
                </span>
                <span class="text-xs text-muted-fg">
                  {t('settings.backup.exportCardSubtitle')}
                </span>
              </div>
            </div>
            <Badge variant="neutral" size="sm">.locops-backup.json</Badge>
          </div>

          <div class="flex flex-col gap-2 border-t border-border-subtle pt-3">
            <Checkbox
              bind:checked={exportSections.include_settings}
              label={t('settings.backup.sectionSettings')}
              description={t('settings.backup.sectionSettingsDesc')}
              testId="backup-export-settings"
            />
            <Checkbox
              bind:checked={exportSections.include_managed_config}
              label={t('settings.backup.sectionManaged')}
              description={t('settings.backup.sectionManagedDesc')}
              testId="backup-export-managed"
            />
            <Checkbox
              bind:checked={exportSections.include_saved_configs}
              label={t('settings.backup.sectionSavedConfigs')}
              description={t('settings.backup.sectionSavedConfigsDesc')}
              testId="backup-export-saved"
            />
            <Checkbox
              bind:checked={exportSections.include_certificates}
              label={t('settings.backup.sectionCertificates')}
              description={t('settings.backup.sectionCertificatesDesc')}
              testId="backup-export-certs"
            />
          </div>

          <div
            class="flex flex-col gap-2.5 rounded-[var(--radius-sm)] border border-border-subtle bg-background/60 p-3"
          >
            <div class="flex items-center justify-between gap-3">
              <div class="flex flex-col gap-0.5">
                <span class="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                  <Icon name="key-round" size={13} class="text-warning" />
                  <span>{t('settings.backup.includeSecretsToggle')}</span>
                </span>
                <span class="text-[11px] text-muted-fg">
                  {t('settings.backup.includeSecretsDesc')}
                </span>
              </div>
              <Switch
                bind:checked={includeEncryptedSecrets}
                ariaLabel={t('settings.backup.includeSecretsToggle')}
                onchange={(enabled) => {
                  if (!enabled) {
                    passphrase = '';
                    confirmPassphrase = '';
                    showPassphrase = false;
                  }
                }}
                testId="backup-export-secrets-toggle"
              />
            </div>

            {#if includeEncryptedSecrets}
              <div class="flex flex-col gap-2 border-t border-border-subtle pt-2.5">
                <div
                  class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-warning-border bg-warning-bg px-2.5 py-2 text-[11px] text-warning-fg"
                >
                  <Icon name="shield" size={13} class="mt-0.5 shrink-0" />
                  <span>{t('settings.backup.encryptedSecretsHint')}</span>
                </div>

                <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    bind:value={passphrase}
                    type={showPassphrase ? 'text' : 'password'}
                    label={t('settings.backup.passphraseLabel')}
                    placeholder={t('settings.backup.passphrasePlaceholder', {
                      min: MIN_BACKUP_PASSPHRASE_LEN,
                    })}
                    testId="backup-export-passphrase"
                  />
                  <Input
                    bind:value={confirmPassphrase}
                    type={showPassphrase ? 'text' : 'password'}
                    label={t('settings.backup.confirmPassphraseLabel')}
                    placeholder={t('settings.backup.confirmPassphrasePlaceholder')}
                    testId="backup-export-passphrase-confirm"
                  />
                </div>

                <div class="flex items-center justify-between gap-2">
                  <span class="text-[11px] text-muted-fg">
                    {#if passphraseStatus === 'too_short'}
                      <span class="text-danger">
                        {t('settings.backup.passphraseTooShort', {
                          min: MIN_BACKUP_PASSPHRASE_LEN,
                        })}
                      </span>
                    {:else if passphraseStatus === 'mismatch'}
                      <span class="text-danger">{t('settings.backup.passphraseMismatch')}</span>
                    {:else if passphraseStatus === 'empty'}
                      {t('settings.backup.passphraseRequired', { min: MIN_BACKUP_PASSPHRASE_LEN })}
                    {:else}
                      <span class="text-success">{t('settings.backup.passphraseReady')}</span>
                    {/if}
                  </span>

                  <Tooltip text={t('settings.backup.togglePassphraseVisibility')}>
                    <Button
                      variant="ghost"
                      size="icon"
                      onclick={() => {
                        showPassphrase = !showPassphrase;
                      }}
                      testId="backup-toggle-passphrase-btn"
                    >
                      <Icon name="eye" size={13} />
                    </Button>
                  </Tooltip>
                </div>
              </div>
            {:else}
              <div class="flex items-start gap-2 text-[11px] text-muted-fg">
                <Icon name="lock" size={12} class="mt-0.5 shrink-0 text-success" />
                <span>{t('settings.backup.plaintextSafeNote')}</span>
              </div>
            {/if}
          </div>

          {#if exportError}
            <div
              class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
            >
              <Icon name="alert-circle" size={14} class="mt-0.5 shrink-0" />
              <span>{exportError}</span>
            </div>
          {/if}

          {#if lastExportOutcome}
            <div
              class="flex flex-col gap-1 rounded-[var(--radius-sm)] border border-success-border bg-success-bg px-3 py-2 text-xs text-success-fg"
              data-testid="backup-export-outcome"
            >
              <div class="flex items-center justify-between gap-2 font-medium">
                <span>{t('settings.backup.exportSuccessTitle')}</span>
                <span class="font-mono text-[11px]">
                  {formatBytes(lastExportOutcome.byte_size)}
                </span>
              </div>
              <code class="font-mono text-[11px] break-all opacity-90">
                {lastExportOutcome.saved_path}
              </code>
            </div>
          {/if}
        </div>

        <div class="flex items-center justify-end border-t border-border-subtle pt-3">
          <Button
            variant="soft"
            size="sm"
            onclick={handleExport}
            disabled={!canExport}
            loading={isExporting}
            testId="backup-export-btn"
          >
            <Icon name="download" size={14} />
            <span>{t('settings.backup.exportAction')}</span>
          </Button>
        </div>
      </div>
    </Card>

    <!-- Import & Restore Card -->
    <Card>
      <div class="flex h-full flex-col justify-between gap-4">
        <div class="flex flex-col gap-3">
          <div class="flex items-start justify-between gap-2">
            <div class="flex items-center gap-2">
              <div
                class="flex size-8 items-center justify-center rounded-[var(--radius-sm)] bg-accent-subtle text-accent"
              >
                <Icon name="upload" size={16} />
              </div>
              <div class="flex flex-col">
                <span class="text-[13px] font-semibold text-foreground">
                  {t('settings.backup.importCardTitle')}
                </span>
                <span class="text-xs text-muted-fg">
                  {t('settings.backup.importCardSubtitle')}
                </span>
              </div>
            </div>
            <Badge variant="info" size="sm">{t('settings.backup.previewFirstBadge')}</Badge>
          </div>

          <div
            class="flex flex-col gap-2 border-t border-border-subtle pt-3 text-xs text-secondary-fg"
          >
            <div class="flex items-start gap-2">
              <Icon name="check-circle" size={14} class="mt-0.5 shrink-0 text-success" />
              <span>{t('settings.backup.importFeatureVerify')}</span>
            </div>
            <div class="flex items-start gap-2">
              <Icon name="check-circle" size={14} class="mt-0.5 shrink-0 text-success" />
              <span>{t('settings.backup.importFeatureDiff')}</span>
            </div>
            <div class="flex items-start gap-2">
              <Icon name="check-circle" size={14} class="mt-0.5 shrink-0 text-success" />
              <span>{t('settings.backup.importFeatureRollback')}</span>
            </div>
          </div>

          {#if importError}
            <div
              class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
            >
              <Icon name="alert-circle" size={14} class="mt-0.5 shrink-0" />
              <span>{importError}</span>
            </div>
          {/if}

          {#if lastRestoreOutcome}
            <div
              class="flex flex-col gap-1 rounded-[var(--radius-sm)] border border-success-border bg-success-bg px-3 py-2 text-xs text-success-fg"
              data-testid="backup-restore-outcome"
            >
              <span class="font-medium">{t('settings.backup.restoreSuccessTitle')}</span>
              <span class="text-[11px] opacity-90">
                {t('settings.backup.restoreSummaryStats', {
                  projects: lastRestoreOutcome.projects_restored,
                  routes: lastRestoreOutcome.routes_restored,
                  domains: lastRestoreOutcome.domains_restored,
                })}
              </span>
            </div>
          {/if}
        </div>

        <div class="flex items-center justify-end border-t border-border-subtle pt-3">
          <Button
            variant="soft"
            size="sm"
            onclick={handleSelectImport}
            loading={isPickingImport}
            disabled={isPickingImport}
            testId="backup-select-import-btn"
          >
            <Icon name="upload" size={14} />
            <span>{t('settings.backup.importAction')}</span>
          </Button>
        </div>
      </div>
    </Card>
  </div>
</section>

{#if activeImportSession}
  <BackupImportModal
    bind:open={isImportModalOpen}
    session={activeImportSession}
    onRestored={handleRestoreCompleted}
    onclose={() => {
      activeImportSession = null;
    }}
  />
{/if}
