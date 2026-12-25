<script lang="ts">
  import { untrack } from 'svelte';
  import { formatAppError, localizationStore, t } from '../i18n/localizationService.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { settingsService } from './settingsService.svelte';
  import { themeStore } from '../theme/themeService.svelte';
  import { densityStore } from '../ui/densityService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { domainService } from '../domains/domainService.svelte';
  import { certificateService } from '../certificates/certificateService.svelte';
  import { gatewayService } from '../gateway/gatewayService.svelte';
  import { firewallService } from '../firewall/firewallService.svelte';
  import { applyBackupImport, repreviewBackupImport } from '../../api/backup';
  import ConfigDiffViewer from '../gateway/ConfigDiffViewer.svelte';
  import { Badge, Button, Checkbox, Icon, Input, Modal, RadioGroup, Skeleton } from '../ui';
  import type { RadioOption } from '../../types/tokens';
  import type {
    BackupCompatibilityWarning,
    BackupConflictItem,
    BackupImportPreview,
    BackupImportSessionStart,
    BackupRestoreMode,
    BackupRestoreOutcome,
    BackupRestoreSections,
  } from '../../types/backup';

  interface Props {
    open?: boolean;
    session: BackupImportSessionStart;
    onclose?: () => void;
    onRestored?: (outcome: BackupRestoreOutcome) => void;
  }

  let { open = $bindable(false), session, onclose, onRestored }: Props = $props();

  let preview = $state<BackupImportPreview>(untrack(() => session.preview));
  let restoreMode = $state<BackupRestoreMode>(untrack(() => session.preview.restore_mode));
  let sections = $state<BackupRestoreSections>(untrack(() => ({ ...session.preview.sections })));
  let unlockPassphrase = $state('');
  let appliedPassphrase = $state<string | null>(null);

  let isUpdatingPreview = $state(false);
  let isApplying = $state(false);
  let errorMessage = $state<string | null>(null);
  let previewSeq = 0;

  $effect(() => {
    // Reset state cleanly when a new session is passed
    const current = session;
    untrack(() => {
      preview = current.preview;
      restoreMode = current.preview.restore_mode;
      sections = { ...current.preview.sections };
      unlockPassphrase = '';
      appliedPassphrase = null;
      errorMessage = null;
    });
  });

  const modeOptions = $derived<RadioOption[]>([
    {
      value: 'merge',
      label: t('settings.backup.modeMerge'),
      description: t('settings.backup.modeMergeDesc'),
    },
    {
      value: 'replace',
      label: t('settings.backup.modeReplace'),
      description: t('settings.backup.modeReplaceDesc'),
    },
  ]);

  function formatTimestamp(epochS: number): string {
    if (!epochS) return '—';
    return new Intl.DateTimeFormat(localizationStore.locale || undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(epochS * 1000));
  }

  function badgeForSeverity(severity: BackupCompatibilityWarning['severity']) {
    switch (severity) {
      case 'blocking':
        return 'danger' as const;
      case 'warning':
        return 'warning' as const;
      case 'info':
        return 'info' as const;
    }
  }

  function localizedWarningMessage(w: BackupCompatibilityWarning): string {
    const key = `settings.backup.warning.${w.code}`;
    const translated = t(key);
    return translated === key ? w.message : `${translated}${w.subject ? ` (${w.subject})` : ''}`;
  }

  function localizedSeverity(severity: string): string {
    const key = `settings.backup.severity.${severity}`;
    const translated = t(key);
    return translated === key ? severity : translated;
  }

  function localizedConflictEntity(entityKind: string): string {
    const key = `settings.backup.conflictEntity.${entityKind}`;
    const translated = t(key);
    return translated === key ? entityKind : translated;
  }

  function localizedConflictDetails(conflict: BackupConflictItem): string {
    if (conflict.entity_kind === 'project' && conflict.resolution === 'update_existing') {
      return t('settings.backup.conflict.projectUpdate');
    }
    if (conflict.entity_kind === 'route' && conflict.resolution === 'overwrite_matching_domain') {
      return conflict.target
        ? t('settings.backup.conflict.routeOverwrite', { target: conflict.target })
        : t('settings.backup.conflict.routeOverwriteGeneric');
    }
    if (conflict.entity_kind === 'certificate' && conflict.resolution === 'update_existing') {
      return t('settings.backup.conflict.certificateUpdate');
    }
    return conflict.details;
  }

  async function refreshPreview(nextPassphrase: string | null = appliedPassphrase): Promise<void> {
    const seq = ++previewSeq;
    isUpdatingPreview = true;
    errorMessage = null;
    try {
      const updated = await repreviewBackupImport({
        session_id: session.session_id,
        restore_mode: restoreMode,
        sections: { ...sections },
        passphrase: nextPassphrase,
      });
      if (seq === previewSeq) {
        preview = updated;
        if (nextPassphrase && updated.secrets_unlocked) {
          appliedPassphrase = nextPassphrase;
        }
      }
    } catch (err) {
      if (seq === previewSeq) {
        errorMessage = formatAppError(err);
      }
    } finally {
      if (seq === previewSeq) {
        isUpdatingPreview = false;
      }
    }
  }

  async function handleUnlockSecrets(): Promise<void> {
    if (!unlockPassphrase.trim()) return;
    await refreshPreview(unlockPassphrase);
  }

  async function syncFrontendStoresAfterRestore(outcome: BackupRestoreOutcome): Promise<void> {
    try {
      let restoredBinaryOverride: string | undefined;
      if (outcome.settings_restored) {
        const freshSettings = await settingsService.reload(true);
        await localizationStore.switchLocale(freshSettings.locale, false);
        await themeStore.applyTheme(freshSettings.themeId, true, false);
        densityStore.setDensity(
          freshSettings.density === 'compact' ? 'compact' : 'comfortable',
          false
        );
        notificationService.hydrateFromAppSettings(freshSettings, false);
        restoredBinaryOverride = freshSettings.caddyBinaryPath ?? '';
      }
      await Promise.allSettled([
        routeService.loadRoutes(),
        domainService.loadDomains(),
        certificateService.loadCertificates(),
        gatewayService.refresh(restoredBinaryOverride),
        firewallService.refresh(),
      ]);
    } catch (err) {
      console.warn('Partial frontend refresh after backup restore:', err);
    }
  }

  async function handleApply(): Promise<void> {
    if (!preview.can_apply || isApplying) return;
    isApplying = true;
    errorMessage = null;
    try {
      const outcome = await applyBackupImport({
        session_id: session.session_id,
        restore_mode: restoreMode,
        sections: { ...sections },
        passphrase: appliedPassphrase,
      });
      unlockPassphrase = '';
      appliedPassphrase = null;
      await syncFrontendStoresAfterRestore(outcome);
      notificationService.success(
        t('settings.backup.restoreSuccessTitle'),
        t('settings.backup.restoreSummaryStats', {
          projects: outcome.projects_restored,
          routes: outcome.routes_restored,
          domains: outcome.domains_restored,
        })
      );
      if (outcome.firewall_warning) {
        notificationService.warning(
          t('settings.backup.firewallRestoreWarning'),
          outcome.firewall_warning
        );
      }
      open = false;
      onRestored?.(outcome);
      onclose?.();
    } catch (err) {
      errorMessage = formatAppError(err);
      notificationService.error(t('settings.backup.restoreErrorTitle'), errorMessage);
    } finally {
      isApplying = false;
    }
  }

  function close(): void {
    unlockPassphrase = '';
    appliedPassphrase = null;
    open = false;
    onclose?.();
  }
</script>

<Modal
  bind:open
  title={t('settings.backup.importModalTitle')}
  description={session.file_name}
  size="xl"
  testId="backup-import-modal"
  onclose={close}
>
  <div class="flex flex-col gap-4">
    <!-- Bundle Metadata Bar -->
    <div
      class="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-background px-3.5 py-2.5 text-xs"
    >
      <div class="flex flex-wrap items-center gap-2">
        <span class="font-mono font-medium text-foreground">
          {formatTimestamp(preview.created_at_epoch_s)}
        </span>
        <Badge variant="neutral" size="sm">LocOps {preview.app_version}</Badge>
        <Badge variant="info" size="sm">{preview.source_platform}</Badge>
      </div>
      <div class="flex items-center gap-2">
        {#if preview.integrity_valid}
          <Badge variant="success" size="sm" dot>
            {t('settings.backup.checksumValid')}
          </Badge>
        {:else}
          <Badge variant="danger" size="sm" dot>
            {t('settings.backup.checksumInvalid')}
          </Badge>
        {/if}
      </div>
    </div>

    <!-- Encrypted Secrets Unlock Section -->
    {#if preview.includes_encrypted_secrets}
      <div
        class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3"
        data-testid="backup-unlock-panel"
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="flex items-center gap-1.5 text-xs font-semibold text-foreground">
            <Icon
              name={preview.secrets_unlocked ? 'unlock' : 'lock'}
              size={14}
              class={preview.secrets_unlocked ? 'text-success' : 'text-warning'}
            />
            <span>{t('settings.backup.encryptedBundleBanner')}</span>
          </span>
          {#if preview.secrets_unlocked}
            <Badge variant="success" size="sm">
              {t('settings.backup.secretsUnlockedBadge', {
                keys: preview.unlocked_tls_keys_count,
                headers: preview.unlocked_sensitive_headers_count,
              })}
            </Badge>
          {:else}
            <Badge variant="warning" size="sm">
              {t('settings.backup.secretsLockedBadge')}
            </Badge>
          {/if}
        </div>

        {#if !preview.secrets_unlocked}
          <div class="flex flex-wrap items-center gap-2">
            <div class="min-w-[240px] flex-1">
              <Input
                bind:value={unlockPassphrase}
                type="password"
                placeholder={t('settings.backup.unlockPlaceholder')}
                testId="backup-unlock-passphrase"
              />
            </div>
            <Button
              variant="soft"
              size="md"
              onclick={handleUnlockSecrets}
              disabled={!unlockPassphrase.trim() || isUpdatingPreview}
              loading={isUpdatingPreview}
              testId="backup-unlock-btn"
            >
              <Icon name="unlock" size={14} />
              <span>{t('settings.backup.unlockAction')}</span>
            </Button>
          </div>
        {/if}
      </div>
    {/if}

    <!-- Compatibility Warnings & Conflicts -->
    {#if preview.warnings.length > 0 || preview.conflicts.length > 0}
      <div class="flex flex-col gap-2" data-testid="backup-preview-warnings">
        {#each preview.warnings as warning, idx (idx)}
          <div
            class="flex items-start justify-between gap-3 rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2 text-xs"
          >
            <span class="text-secondary-fg">{localizedWarningMessage(warning)}</span>
            <Badge variant={badgeForSeverity(warning.severity)} size="sm">
              {localizedSeverity(warning.severity)}
            </Badge>
          </div>
        {/each}

        {#if preview.conflicts.length > 0}
          <div
            class="rounded-[var(--radius-sm)] border border-warning-border bg-warning-bg/40 px-3 py-2 text-xs"
          >
            <div class="mb-1 font-semibold text-foreground">
              {t('settings.backup.conflictsTitle', { count: preview.conflicts.length })}
            </div>
            <ul class="m-0 flex list-disc flex-col gap-0.5 pl-4 text-secondary-fg">
              {#each preview.conflicts.slice(0, 6) as c (c.entity_kind + c.identifier)}
                <li>
                  <span class="font-mono">
                    {localizedConflictEntity(c.entity_kind)}: {c.identifier}
                  </span>
                  — {localizedConflictDetails(c)}
                </li>
              {/each}
            </ul>
          </div>
        {/if}
      </div>
    {/if}

    <!-- Restore Options -->
    <div
      class="grid grid-cols-1 gap-4 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5 md:grid-cols-2"
    >
      <div class="flex flex-col gap-2">
        <span class="text-xs font-semibold text-foreground">
          {t('settings.backup.restoreModeTitle')}
        </span>
        <RadioGroup
          bind:value={restoreMode}
          items={modeOptions}
          ariaLabel={t('settings.backup.restoreModeTitle')}
          onchange={() => {
            void refreshPreview();
          }}
          testId="backup-restore-mode"
        />
      </div>

      <div class="flex flex-col gap-2">
        <span class="text-xs font-semibold text-foreground">
          {t('settings.backup.sectionsToRestore')}
        </span>
        <div class="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          {#if preview.has_settings}
            <Checkbox
              bind:checked={sections.restore_settings}
              label={t('settings.backup.sectionSettings')}
              onchange={() => void refreshPreview()}
              testId="backup-import-settings"
            />
          {/if}
          {#if preview.has_managed_config}
            <Checkbox
              bind:checked={sections.restore_managed_config}
              label={t('settings.backup.sectionManaged')}
              onchange={() => void refreshPreview()}
              testId="backup-import-managed"
            />
          {/if}
          {#if preview.has_saved_configs}
            <Checkbox
              bind:checked={sections.restore_saved_configs}
              label={t('settings.backup.sectionSavedConfigs')}
              onchange={() => void refreshPreview()}
              testId="backup-import-saved"
            />
          {/if}
          {#if preview.has_certificates}
            <Checkbox
              bind:checked={sections.restore_certificates}
              label={t('settings.backup.sectionCertificates')}
              onchange={() => void refreshPreview()}
              testId="backup-import-certs"
            />
          {/if}
          {#if preview.secrets_unlocked}
            <Checkbox
              bind:checked={sections.restore_secrets}
              label={t('settings.backup.restoreSecretsOption')}
              onchange={() => void refreshPreview()}
              testId="backup-import-secrets"
            />
          {/if}
          {#if preview.has_managed_config}
            <Checkbox
              bind:checked={sections.apply_to_gateway}
              label={t('settings.backup.applyGatewayOption')}
              onchange={() => void refreshPreview()}
              testId="backup-import-apply-gateway"
            />
          {/if}
          {#if preview.has_managed_config && preview.firewall_rules_count > 0 && sections.restore_managed_config}
            <Checkbox
              bind:checked={sections.restore_firewall_rules}
              label={t('settings.backup.restoreFirewallOption', {
                missing: preview.missing_firewall_rules_count,
                total: preview.firewall_rules_count,
              })}
              onchange={() => void refreshPreview()}
              testId="backup-import-firewall"
            />
          {/if}
        </div>
      </div>
    </div>

    <!-- Settings Diff Table -->
    {#if preview.settings_diff.length > 0}
      <div class="flex flex-col gap-1.5">
        <span class="text-xs font-semibold text-foreground">
          {t('settings.backup.settingsDiffTitle')}
        </span>
        <div
          class="overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface text-xs"
        >
          {#each preview.settings_diff as sd (sd.field)}
            <div
              class="grid grid-cols-3 gap-2 border-b border-border-subtle px-3 py-1.5 last:border-b-0"
            >
              <span class="font-mono text-secondary-fg">{sd.field}</span>
              <span class="font-mono text-muted-fg line-through">{sd.before || '—'}</span>
              <span class="font-mono text-foreground">{sd.after || '—'}</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}

    <!-- Saved Configs / Certificates / Firewall Rules Summary Badges -->
    {#if (sections.restore_saved_configs && preview.has_saved_configs) || (sections.restore_certificates && preview.has_certificates) || (sections.restore_managed_config && sections.restore_firewall_rules && preview.firewall_rules_count > 0)}
      <div class="flex flex-wrap items-center gap-2 text-xs">
        {#if sections.restore_saved_configs && preview.has_saved_configs}
          <Badge variant="info" size="sm">
            {t('settings.backup.savedConfigsSummary', {
              added: preview.saved_configs_added,
              updated: preview.saved_configs_updated,
              removed: preview.saved_configs_removed,
            })}
          </Badge>
        {/if}
        {#if sections.restore_certificates && preview.has_certificates}
          <Badge variant="info" size="sm">
            {t('settings.backup.certsSummary', { count: preview.certificates_to_import })}
          </Badge>
        {/if}
        {#if sections.restore_managed_config && sections.restore_firewall_rules && preview.firewall_rules_count > 0}
          <Badge variant="info" size="sm">
            {t('settings.backup.firewallRulesSummary', {
              missing: preview.missing_firewall_rules_count,
              total: preview.firewall_rules_count,
            })}
          </Badge>
        {/if}
      </div>
    {/if}

    <!-- Config Diff Viewer (reused from LOC-0070) -->
    {#if isUpdatingPreview}
      <div class="flex flex-col gap-2">
        <Skeleton height="18px" />
        <Skeleton height="72px" />
      </div>
    {:else if preview.config_diff}
      <div class="max-h-[340px] overflow-y-auto pr-1">
        <ConfigDiffViewer diff={preview.config_diff} testId="backup-import-diff-viewer" />
      </div>
    {/if}

    {#if errorMessage}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-circle" size={14} class="mt-0.5 shrink-0" />
        <span>{errorMessage}</span>
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <div class="flex w-full items-center justify-between gap-3">
      <span class="text-xs text-muted-fg">{t('settings.backup.autoSnapshotFooterNote')}</span>
      <div class="flex items-center gap-2">
        <Button variant="secondary" size="sm" onclick={close} disabled={isApplying}>
          {t('common.cancel')}
        </Button>
        <Button
          variant={restoreMode === 'replace' ? 'danger' : 'primary'}
          size="sm"
          onclick={handleApply}
          disabled={!preview.can_apply || isApplying || isUpdatingPreview}
          loading={isApplying}
          testId="backup-apply-restore-btn"
        >
          <Icon name="rotate-cw" size={14} />
          <span>{t('settings.backup.applyRestoreAction')}</span>
        </Button>
      </div>
    </div>
  {/snippet}
</Modal>
