<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import {
    localizationStore,
    t,
    formatAppError,
    formatApplyOutcome,
  } from '../i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    Card,
    CodeEditor,
    CodeHighlight,
    Icon,
    Input,
    Modal,
    SearchInput,
    Textarea,
    Tooltip,
    cn,
  } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { firewallService } from '../firewall/firewallService.svelte';
  import ConfigDiffModal from './ConfigDiffModal.svelte';
  import ConfigRollbackModal from './ConfigRollbackModal.svelte';
  import SavedConfigModal from './SavedConfigModal.svelte';
  import {
    formatPreservedDirectives,
    formatRollbackOutcomeMessage,
    formatSnapshotNote,
  } from './snapshotDisplay';
  import type {
    ApplyOutcome,
    CaddyConfigImportPreview,
    CaddyConfigInspection,
    CaddyConfigSourceFormat,
    CaddyDiscoveryResult,
    ConfigConversionResult,
    GatewayConfigSnapshotEntry,
    GatewayConfigSnapshotSummary,
    SavedConfigEntry,
    SavedConfigSummary,
    SnapshotRollbackOutcome,
  } from '../../types/gateway';

  interface Props {
    discovery: CaddyDiscoveryResult | null;
    onConfigChanged?: () => Promise<void> | void;
  }

  let { discovery, onConfigChanged }: Props = $props();

  let activeInspection = $state<CaddyConfigInspection | null>(null);
  let showInspectModal = $state(false);
  let showImportModal = $state(false);
  let importContent = $state('');
  let importFormat = $state<CaddyConfigSourceFormat>('caddyfile');
  let importPreview = $state<CaddyConfigImportPreview | null>(null);
  let isConvertingImport = $state(false);
  let pendingImportLossy = $state<ConfigConversionResult | null>(null);
  let importOfflineNotice = $state<string | null>(null);
  let isPreviewing = $state(false);
  let isApplying = $state(false);
  let isRollingBack = $state(false);
  let isInspecting = $state(false);

  let snapshots = $state<GatewayConfigSnapshotSummary[]>([]);
  let isLoadingSnapshots = $state(false);
  let viewedSnapshot = $state<GatewayConfigSnapshotEntry | null>(null);
  let showSnapshotViewModal = $state(false);
  let rollbackTargetSnapshot = $state<GatewayConfigSnapshotEntry | null>(null);
  let showRollbackConfirmModal = $state(false);
  let snapshotToDelete = $state<GatewayConfigSnapshotSummary | null>(null);
  let isDeletingSnapshot = $state(false);
  let showDiffModal = $state(false);
  let diffInitialBaseId = $state<string | null>(null);
  let diffInitialTargetId = $state<string | null>(null);
  let showCheckpointModal = $state(false);
  let checkpointLabel = $state('');
  let checkpointNote = $state('');
  let isCreatingCheckpoint = $state(false);
  let historySearchQuery = $state('');
  let showAllSnapshots = $state(false);
  let editingNoteLabel = $state('');
  let editingNoteText = $state('');
  let viewingOriginalNote = $state('');
  let viewingInitialLocalizedNote = $state('');
  let isSavingSnapshotMetadata = $state(false);

  let savedConfigs = $state<SavedConfigSummary[]>([]);
  let isLoadingSaved = $state(false);
  let showSaveConfigModal = $state(false);
  let saveConfigMode = $state<'current' | 'custom'>('current');
  let viewedSavedConfig = $state<SavedConfigEntry | null>(null);
  let showSavedViewModal = $state(false);
  let savedConfigToDelete = $state<SavedConfigSummary | null>(null);
  let isApplyingSavedId = $state<string | null>(null);
  let isDeletingSaved = $state(false);

  let undoBanner = $state<{
    previousSnapshotId: string;
  } | null>(null);

  const activeSnapshotSummary = $derived(snapshots.find((s) => s.is_active) ?? null);
  const readableInspectDirectives = $derived(
    formatPreservedDirectives(activeInspection?.unmanaged_directives ?? [])
  );
  const readableImportDirectives = $derived(
    formatPreservedDirectives(importPreview?.preserved_directives ?? [])
  );
  const hasRedactedPlaceholders = $derived(importContent.includes('[REDACTED]'));

  const filteredSnapshots = $derived.by(() => {
    const q = historySearchQuery.trim().toLowerCase();
    if (!q) return snapshots;
    return snapshots.filter((snap) => {
      const timeStr = formatLocalTime(snap.timestamp_epoch_s).toLowerCase();
      const triggerStr = getTriggerLabel(snap.trigger_kind).toLowerCase();
      const localizedNote = formatSnapshotNote(snap.note, t).toLowerCase();
      return (
        timeStr.includes(q) ||
        snap.config_hash.toLowerCase().includes(q) ||
        (snap.label?.toLowerCase().includes(q) ?? false) ||
        (snap.note?.toLowerCase().includes(q) ?? false) ||
        localizedNote.includes(q) ||
        triggerStr.includes(q)
      );
    });
  });

  const visibleSnapshots = $derived(
    historySearchQuery.trim() || showAllSnapshots
      ? filteredSnapshots
      : filteredSnapshots.slice(0, 8)
  );

  async function loadSavedConfigs(): Promise<void> {
    isLoadingSaved = true;
    try {
      savedConfigs = await invoke<SavedConfigSummary[]>('gateway_list_saved_configs');
    } catch {
      // Non-fatal in non-Tauri environments
    } finally {
      isLoadingSaved = false;
    }
  }

  async function loadSnapshots(): Promise<void> {
    isLoadingSnapshots = true;
    try {
      snapshots = await invoke<GatewayConfigSnapshotSummary[]>('gateway_list_config_snapshots', {
        limit: 50,
      });
    } catch {
      // Non-fatal in non-Tauri or recovery states
    } finally {
      isLoadingSnapshots = false;
    }
  }

  function formatLocalTime(epochS: number): string {
    if (!epochS) return '—';
    const d = new Date(epochS * 1000);
    return new Intl.DateTimeFormat(localizationStore.locale || undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(d);
  }

  function getTriggerLabel(kind: string): string {
    switch (kind) {
      case 'initial':
      case 'apply':
      case 'import':
      case 'route_change':
      case 'pre_rollback':
      case 'pre_restore':
      case 'backup_restore':
      case 'rollback':
      case 'manual':
        return t(`gateway.history.trigger.${kind}`);
      default:
        return kind;
    }
  }

  async function inspectSnapshot(snapshotId: string): Promise<void> {
    try {
      const entry = await invoke<GatewayConfigSnapshotEntry>('gateway_get_config_snapshot', {
        snapshotId,
      });
      viewedSnapshot = entry;
      editingNoteLabel = entry.label ?? '';
      viewingOriginalNote = entry.note ?? '';
      viewingInitialLocalizedNote = entry.note ? formatSnapshotNote(entry.note, t) : '';
      editingNoteText = viewingInitialLocalizedNote;
      showSnapshotViewModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    }
  }

  function openDiffForSnapshot(snap: GatewayConfigSnapshotSummary): void {
    if (snap.is_active) {
      const previous = snapshots.find((item) => !item.is_active);
      diffInitialBaseId = previous?.id ?? snap.id;
      diffInitialTargetId = null;
    } else {
      diffInitialBaseId = snap.id;
      diffInitialTargetId = null;
    }
    showDiffModal = true;
  }

  async function createCheckpoint(): Promise<void> {
    if (isCreatingCheckpoint) return;
    isCreatingCheckpoint = true;
    try {
      await invoke<GatewayConfigSnapshotEntry>('gateway_create_config_checkpoint', {
        label: checkpointLabel.trim() || null,
        note: checkpointNote.trim() || null,
      });
      notificationService.success(t('gateway.history.checkpointSuccess'));
      showCheckpointModal = false;
      checkpointLabel = '';
      checkpointNote = '';
      await loadSnapshots();
    } catch (err: unknown) {
      notificationService.error(t('gateway.history.checkpointFailed'), formatAppError(err));
    } finally {
      isCreatingCheckpoint = false;
    }
  }

  async function saveViewedSnapshotMetadata(): Promise<void> {
    if (!viewedSnapshot || isSavingSnapshotMetadata) return;
    isSavingSnapshotMetadata = true;
    try {
      const trimmedNote = editingNoteText.trim();
      const noteToSave =
        trimmedNote === viewingInitialLocalizedNote.trim()
          ? viewingOriginalNote.trim() || null
          : trimmedNote || null;
      const updated = await invoke<GatewayConfigSnapshotEntry>('gateway_update_snapshot_metadata', {
        snapshotId: viewedSnapshot.id,
        label: editingNoteLabel.trim() || null,
        note: noteToSave,
      });
      viewedSnapshot = updated;
      viewingOriginalNote = updated.note ?? '';
      viewingInitialLocalizedNote = updated.note ? formatSnapshotNote(updated.note, t) : '';
      editingNoteText = viewingInitialLocalizedNote;
      notificationService.success(t('gateway.history.metadataSuccess'));
      await loadSnapshots();
    } catch (err: unknown) {
      notificationService.error(t('gateway.history.metadataFailed'), formatAppError(err));
    } finally {
      isSavingSnapshotMetadata = false;
    }
  }

  async function promptRollbackToSnapshot(snapshotId: string): Promise<void> {
    try {
      await routeService.loadRoutes();
      rollbackTargetSnapshot = await invoke<GatewayConfigSnapshotEntry>(
        'gateway_get_config_snapshot',
        { snapshotId }
      );
      showRollbackConfirmModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configRollbackFailed'), formatAppError(err));
    }
  }

  async function executeRollbackToSnapshot(
    snapshotId: string,
    isUndo = false,
    createCheckpoint = true,
    restoreFirewallRules = false
  ): Promise<void> {
    isRollingBack = true;
    try {
      const outcome = await invoke<SnapshotRollbackOutcome>('gateway_rollback_to_snapshot', {
        snapshotId,
        createCheckpoint: isUndo ? false : createCheckpoint,
        restoreFirewallRules: isUndo ? false : restoreFirewallRules,
      });
      showRollbackConfirmModal = false;
      rollbackTargetSnapshot = null;

      if (!isUndo && outcome.previous_snapshot_id) {
        undoBanner = {
          previousSnapshotId: outcome.previous_snapshot_id,
        };
      } else {
        undoBanner = null;
      }

      notificationService.success(
        t('gateway.configRollbackSuccess'),
        formatRollbackOutcomeMessage(outcome, t)
      );
      if (outcome.firewall_warning) {
        notificationService.warning(t('gateway.rollbackFirewallWarning'), outcome.firewall_warning);
      }
      await routeService.loadRoutes();
      await Promise.all([loadSnapshots(), loadSavedConfigs(), firewallService.refresh()]);
      await onConfigChanged?.();
    } catch (err: unknown) {
      notificationService.error(t('gateway.configRollbackFailed'), formatAppError(err));
    } finally {
      isRollingBack = false;
    }
  }

  async function inspectSavedConfig(configId: string): Promise<void> {
    try {
      viewedSavedConfig = await invoke<SavedConfigEntry>('gateway_get_saved_config', { configId });
      showSavedViewModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    }
  }

  async function applySavedConfig(configId: string): Promise<void> {
    if (isApplyingSavedId || isRollingBack) return;
    isApplyingSavedId = configId;
    try {
      const outcome = await invoke<SnapshotRollbackOutcome>('gateway_apply_saved_config', {
        configId,
      });
      undoBanner = outcome.previous_snapshot_id
        ? { previousSnapshotId: outcome.previous_snapshot_id }
        : null;
      notificationService.success(
        t('gateway.saved.applySuccess'),
        formatRollbackOutcomeMessage(outcome, t)
      );
      await routeService.loadRoutes();
      await Promise.all([loadSnapshots(), loadSavedConfigs()]);
      await onConfigChanged?.();
    } catch (err: unknown) {
      notificationService.error(t('gateway.saved.applyFailed'), formatAppError(err));
    } finally {
      isApplyingSavedId = null;
    }
  }

  async function confirmDeleteSavedConfig(): Promise<void> {
    if (!savedConfigToDelete || isDeletingSaved) return;
    isDeletingSaved = true;
    try {
      await invoke<boolean>('gateway_delete_saved_config', {
        configId: savedConfigToDelete.id,
      });
      notificationService.success(t('gateway.saved.deleteSuccess'), savedConfigToDelete.name);
      savedConfigToDelete = null;
      await loadSavedConfigs();
    } catch (err: unknown) {
      notificationService.error(t('gateway.saved.deleteFailed'), formatAppError(err));
    } finally {
      isDeletingSaved = false;
    }
  }

  async function confirmDeleteSnapshot(): Promise<void> {
    if (!snapshotToDelete || isDeletingSnapshot) return;
    isDeletingSnapshot = true;
    try {
      await invoke<boolean>('gateway_delete_config_snapshot', {
        snapshotId: snapshotToDelete.id,
      });
      notificationService.success(t('gateway.history.deleteSuccess'));
      snapshotToDelete = null;
      await loadSnapshots();
    } catch (err: unknown) {
      notificationService.error(t('gateway.history.deleteFailed'), formatAppError(err));
    } finally {
      isDeletingSnapshot = false;
    }
  }

  onMount(() => {
    void loadSnapshots();
    void loadSavedConfigs();
    void routeService.loadRoutes();
  });

  async function inspectActiveConfig(): Promise<void> {
    isInspecting = true;
    try {
      activeInspection = await invoke<CaddyConfigInspection>('gateway_caddy_inspect_config', {
        rawCaddyfile: null,
      });
      showInspectModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configValidationFailed'), formatAppError(err));
    } finally {
      isInspecting = false;
    }
  }

  function openImportModal(): void {
    importContent = '';
    importPreview = null;
    pendingImportLossy = null;
    importOfflineNotice = null;
    isConvertingImport = false;
    showImportModal = true;
  }

  async function switchImportFormat(targetFormat: CaddyConfigSourceFormat): Promise<void> {
    if (targetFormat === importFormat || isConvertingImport) return;
    pendingImportLossy = null;

    if (!importContent.trim()) {
      importFormat = targetFormat;
      importOfflineNotice = null;
      importPreview = null;
      return;
    }

    isConvertingImport = true;
    try {
      const res = await invoke<ConfigConversionResult>('gateway_convert_config_format', {
        content: importContent,
        fromFormat: importFormat,
        toFormat: targetFormat,
      });

      if (res.has_lossy_blocks && importFormat === 'json' && targetFormat === 'caddyfile') {
        pendingImportLossy = res;
        return;
      }

      importContent = res.converted_content;
      importFormat = res.target_format;
      importPreview = null;
      importOfflineNotice = res.used_offline_fallback
        ? t('gateway.saved.offlineFallbackNotice')
        : null;
    } catch (err: unknown) {
      notificationService.warning(t('gateway.saved.conversionFailed'), formatAppError(err));
    } finally {
      isConvertingImport = false;
    }
  }

  function confirmImportLossyConversion(): void {
    if (!pendingImportLossy) return;
    importContent = pendingImportLossy.converted_content;
    importFormat = pendingImportLossy.target_format;
    importPreview = null;
    importOfflineNotice = pendingImportLossy.used_offline_fallback
      ? t('gateway.saved.offlineFallbackNotice')
      : null;
    pendingImportLossy = null;
  }

  function formatJsonInput(): void {
    if (!importContent.trim()) return;
    try {
      const parsed = JSON.parse(importContent);
      importContent = JSON.stringify(parsed, null, 2);
    } catch (err: unknown) {
      notificationService.warning(t('gateway.jsonSyntaxError'), formatAppError(err));
    }
  }

  async function loadFromActiveCaddy(): Promise<void> {
    try {
      const targetFormat = importFormat;
      const inspection = await invoke<CaddyConfigInspection>('gateway_caddy_inspect_config');
      if (inspection?.raw_content) {
        const sourceFormat: CaddyConfigSourceFormat =
          inspection.format === 'json' ? 'json' : 'caddyfile';
        let loadedContent = inspection.raw_content;
        let nextOfflineNotice: string | null = null;

        if (sourceFormat !== targetFormat) {
          const converted = await invoke<ConfigConversionResult>('gateway_convert_config_format', {
            content: loadedContent,
            fromFormat: sourceFormat,
            toFormat: targetFormat,
          });
          loadedContent = converted.converted_content;
          nextOfflineNotice = converted.used_offline_fallback
            ? t('gateway.saved.offlineFallbackNotice')
            : null;
        } else if (targetFormat === 'json') {
          try {
            loadedContent = JSON.stringify(JSON.parse(loadedContent), null, 2);
          } catch {
            // ignore
          }
        }

        importContent = loadedContent;
        importFormat = targetFormat;
        importOfflineNotice = nextOfflineNotice;
        pendingImportLossy = null;
        await previewImport();
        notificationService.success(t('gateway.configLoadedTitle'), t('gateway.configLoadedDesc'));
      } else {
        notificationService.warning(t('gateway.configEmptyTitle'), '');
      }
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    }
  }

  async function previewImport(): Promise<void> {
    if (!importContent.trim()) return;
    isPreviewing = true;
    try {
      importPreview = await invoke<CaddyConfigImportPreview>('gateway_caddy_import_preview', {
        content: importContent,
        format: importFormat,
      });
      if (!importPreview.validation.is_valid) {
        notificationService.warning(
          t('gateway.configValidationFailed'),
          importPreview.validation.diagnostics.join('; ')
        );
      }
    } catch (err: unknown) {
      notificationService.error(t('gateway.configValidationFailed'), formatAppError(err));
    } finally {
      isPreviewing = false;
    }
  }

  async function applyImport(): Promise<void> {
    if (!importPreview) return;
    isApplying = true;
    try {
      const outcome = await invoke<ApplyOutcome>('gateway_caddy_apply_import', {
        preview: importPreview,
      });
      if (outcome.applied) {
        notificationService.success(t('gateway.configAppliedSuccess'), formatApplyOutcome(outcome));
        showImportModal = false;
        undoBanner = null;
        await routeService.loadRoutes();
        await Promise.all([loadSnapshots(), loadSavedConfigs()]);
        await onConfigChanged?.();
      } else {
        notificationService.error(t('gateway.configValidationFailed'), formatApplyOutcome(outcome));
      }
    } catch (err: unknown) {
      const formatted = formatAppError(err);
      notificationService.error(t('gateway.configValidationFailed'), formatted);
    } finally {
      isApplying = false;
    }
  }

  async function copyActiveCaddyfile(): Promise<void> {
    if (!activeInspection?.raw_content) return;
    try {
      await navigator.clipboard.writeText(activeInspection.raw_content);
      notificationService.success(t('gateway.copyConfig'), t('gateway.copiedConfig'));
    } catch {
      // clipboard fallback
    }
  }
</script>

<!-- Gateway Configuration Management -->
<Card>
  <div class="flex flex-col gap-4">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2">
          <h3 class="m-0 text-base font-semibold text-foreground">{t('gateway.configTitle')}</h3>
          <Badge
            variant={discovery?.status?.mode === 'externally_managed' ? 'warning' : 'info'}
            size="sm"
          >
            {discovery?.status?.mode ?? 'locops_managed'}
          </Badge>
          {#if activeSnapshotSummary}
            <Badge variant="success" size="sm" dot>
              {t('gateway.history.versionActive')}
            </Badge>
          {/if}
        </div>
        <p class="m-0 text-[13px] text-secondary-fg">{t('gateway.configDesc')}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" onclick={inspectActiveConfig} disabled={isInspecting}>
          <Icon name="eye" size={14} />
          <span>{t('gateway.inspectConfig')}</span>
        </Button>

        <Button variant="outline" size="sm" onclick={openImportModal}>
          <Icon name="upload" size={14} />
          <span>{t('gateway.importConfig')}</span>
        </Button>
      </div>
    </div>

    {#if undoBanner}
      <div
        role="status"
        class="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-info-border bg-info-bg px-3.5 py-2.5 text-xs text-info-fg"
      >
        <div class="flex min-w-0 items-center gap-2">
          <Icon name="rotate-cw" size={14} class="shrink-0" />
          <span>
            {t('gateway.rollbackUndoBanner')}
          </span>
        </div>
        <div class="flex items-center gap-2">
          <Button
            variant="soft"
            size="sm"
            loading={isRollingBack}
            onclick={() =>
              undoBanner && void executeRollbackToSnapshot(undoBanner.previousSnapshotId, true)}
          >
            {t('gateway.rollbackUndoButton')}
          </Button>
          <Button
            variant="ghost"
            size="icon"
            ariaLabel={t('common.close')}
            onclick={() => (undoBanner = null)}
          >
            <Icon name="x" size={13} />
          </Button>
        </div>
      </div>
    {/if}

    <!-- Named Saved Configurations -->
    <div class="flex flex-col gap-2.5 border-t border-border-subtle pt-3.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-col gap-0.5">
          <span class="text-xs font-semibold uppercase tracking-wider text-muted-fg">
            {t('gateway.saved.title', { count: savedConfigs.length })}
          </span>
          <span class="text-xs text-secondary-fg">{t('gateway.saved.subtitle')}</span>
        </div>

        <div class="flex flex-wrap items-center gap-1.5">
          <Button
            variant="secondary"
            size="sm"
            onclick={() => {
              saveConfigMode = 'current';
              showSaveConfigModal = true;
            }}
          >
            <Icon name="plus" size={13} />
            <span>{t('gateway.saved.saveCurrentBtn')}</span>
          </Button>
          <Button
            variant="outline"
            size="sm"
            onclick={() => {
              saveConfigMode = 'custom';
              showSaveConfigModal = true;
            }}
          >
            <Icon name="file-code" size={13} />
            <span>{t('gateway.saved.newCustomBtn')}</span>
          </Button>
          <Tooltip text={t('common.refresh')}>
            <Button
              variant="ghost"
              size="icon"
              onclick={loadSavedConfigs}
              disabled={isLoadingSaved}
              ariaLabel={t('common.refresh')}
            >
              <Icon name="refresh-cw" size={13} class={cn(isLoadingSaved && 'animate-spin')} />
            </Button>
          </Tooltip>
        </div>
      </div>

      {#if savedConfigs.length === 0}
        <p class="m-0 py-1.5 text-xs text-muted-fg">{t('gateway.saved.empty')}</p>
      {:else}
        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-sm)] border border-border-subtle bg-background"
        >
          {#each savedConfigs as cfg (cfg.id)}
            <div
              class={cn(
                'flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-xs transition-colors hover:bg-surface-hover/50',
                cfg.is_matching_active && 'bg-surface/60'
              )}
            >
              <div class="flex min-w-0 flex-1 flex-col gap-1">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-semibold text-foreground">{cfg.name}</span>
                  <Badge variant="neutral" size="sm">
                    {cfg.source_format === 'json' ? 'JSON' : 'Caddyfile'}
                  </Badge>
                  {#if cfg.is_matching_active}
                    <Badge variant="success" size="sm" dot>
                      {t('gateway.saved.appliedBadge')}
                    </Badge>
                  {/if}
                  {#if cfg.has_preserved_directives}
                    <Badge variant="warning" size="sm">
                      {t('gateway.saved.hasExtraDirectives')}
                    </Badge>
                  {/if}
                </div>
                <div class="flex flex-wrap items-center gap-2.5 text-[11px] text-muted-fg">
                  {#if cfg.description}
                    <span class="truncate text-secondary-fg">{cfg.description}</span>
                    <span>·</span>
                  {/if}
                  <span>
                    {t('gateway.history.routesSummary', {
                      active: cfg.active_routes_count,
                      total: cfg.routes_count,
                    })}
                  </span>
                  <span class="font-mono">{formatLocalTime(cfg.updated_at_epoch_s)}</span>
                </div>
              </div>

              <div class="flex shrink-0 items-center gap-1.5">
                <Tooltip text={t('gateway.history.viewSnapshot')}>
                  <Button
                    variant="ghost"
                    size="icon"
                    ariaLabel={t('gateway.history.viewSnapshot')}
                    onclick={() => void inspectSavedConfig(cfg.id)}
                  >
                    <Icon name="eye" size={13} />
                  </Button>
                </Tooltip>
                <Button
                  variant={cfg.is_matching_active ? 'secondary' : 'soft'}
                  size="sm"
                  loading={isApplyingSavedId === cfg.id}
                  disabled={Boolean(isApplyingSavedId) || isRollingBack}
                  onclick={() => void applySavedConfig(cfg.id)}
                >
                  <Icon name="play" size={12} />
                  <span>{t('gateway.saved.applyAction')}</span>
                </Button>
                <Tooltip text={t('gateway.saved.deleteAction')}>
                  <Button
                    variant="ghost"
                    size="icon"
                    class="text-muted-fg hover:text-danger-fg"
                    ariaLabel={t('gateway.saved.deleteAction')}
                    onclick={() => {
                      savedConfigToDelete = cfg;
                    }}
                  >
                    <Icon name="trash" size={13} />
                  </Button>
                </Tooltip>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <!-- Configuration History -->
    <div class="flex flex-col gap-2.5 border-t border-border-subtle pt-3.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-xs font-semibold uppercase tracking-wider text-muted-fg">
          {t('gateway.history.title', { count: snapshots.length })}
        </span>
        <div class="flex flex-wrap items-center gap-1.5">
          <Tooltip text={t('gateway.history.checkpointModalDesc')}>
            <Button
              variant="soft"
              size="sm"
              onclick={() => {
                checkpointLabel = '';
                checkpointNote = '';
                showCheckpointModal = true;
              }}
              testId="gateway-create-checkpoint-btn"
            >
              <Icon name="plus" size={13} />
              <span>{t('gateway.history.createCheckpointBtn')}</span>
            </Button>
          </Tooltip>
          <Button
            variant="outline"
            size="sm"
            disabled={snapshots.length === 0}
            onclick={() => {
              diffInitialBaseId =
                snapshots.find((s) => !s.is_active)?.id ?? snapshots[0]?.id ?? null;
              diffInitialTargetId = null;
              showDiffModal = true;
            }}
            testId="gateway-compare-versions-btn"
          >
            <Icon name="git-merge" size={13} />
            <span>{t('gateway.history.compareBtn')}</span>
          </Button>
          <Tooltip text={t('common.refresh')}>
            <Button
              variant="ghost"
              size="icon"
              onclick={loadSnapshots}
              disabled={isLoadingSnapshots}
              ariaLabel={t('common.refresh')}
            >
              <Icon name="refresh-cw" size={13} class={cn(isLoadingSnapshots && 'animate-spin')} />
            </Button>
          </Tooltip>
        </div>
      </div>

      {#if snapshots.length > 4}
        <SearchInput
          bind:value={historySearchQuery}
          size="sm"
          placeholder={t('gateway.history.searchPlaceholder')}
        />
      {/if}

      {#if snapshots.length === 0}
        <p class="m-0 py-2 text-xs text-muted-fg">{t('gateway.history.empty')}</p>
      {:else if visibleSnapshots.length === 0}
        <p class="m-0 py-2 text-xs text-muted-fg">
          {t('gateway.history.searchEmpty', { query: historySearchQuery.trim() })}
        </p>
      {:else}
        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-sm)] border border-border-subtle bg-background"
        >
          {#each visibleSnapshots as snap (snap.id)}
            <div
              class={cn(
                'flex flex-wrap items-center justify-between gap-3 px-3 py-2 text-xs transition-colors hover:bg-surface-hover/50',
                snap.is_active && 'bg-surface/60'
              )}
            >
              <div class="flex min-w-0 flex-1 flex-col gap-1">
                <div class="flex min-w-0 flex-wrap items-center gap-2">
                  <span class="font-mono text-[11px] font-semibold text-foreground">
                    {formatLocalTime(snap.timestamp_epoch_s)}
                  </span>
                  {#if snap.is_active}
                    <Badge variant="success" size="sm" dot>
                      {t('gateway.history.versionActive')}
                    </Badge>
                  {/if}
                  <Badge variant="neutral" size="sm">{getTriggerLabel(snap.trigger_kind)}</Badge>
                  {#if snap.label}
                    <span class="truncate font-semibold text-foreground">{snap.label}</span>
                  {/if}
                  <span class="text-secondary-fg">
                    {t('gateway.history.routesSummary', {
                      active: snap.active_routes_count,
                      total: snap.routes_count,
                    })}
                  </span>
                  <code class="font-mono text-[10px] text-muted-fg">
                    #{snap.config_hash.slice(0, 8)}
                  </code>
                </div>
                {#if snap.note}
                  <span class="truncate text-[11px] text-secondary-fg">
                    {formatSnapshotNote(snap.note, t)}
                  </span>
                {/if}
              </div>

              <div class="flex shrink-0 items-center gap-1.5">
                <Button
                  variant="ghost"
                  size="sm"
                  onclick={() => openDiffForSnapshot(snap)}
                  testId={`gateway-diff-snapshot-${snap.id}`}
                >
                  <Icon name="git-merge" size={12} />
                  <span>{t('gateway.history.diffBtn')}</span>
                </Button>
                <Button variant="ghost" size="sm" onclick={() => inspectSnapshot(snap.id)}>
                  <Icon name="eye" size={12} />
                  <span>{t('gateway.history.viewSnapshot')}</span>
                </Button>
                {#if !snap.is_active}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={isRollingBack || Boolean(isApplyingSavedId)}
                    onclick={() => promptRollbackToSnapshot(snap.id)}
                  >
                    <Icon name="rotate-cw" size={12} />
                    <span>{t('gateway.history.rollbackAction')}</span>
                  </Button>
                  <Tooltip text={t('gateway.history.deleteAction')}>
                    <Button
                      variant="ghost"
                      size="icon"
                      class="text-muted-fg hover:text-danger-fg"
                      ariaLabel={t('gateway.history.deleteAction')}
                      onclick={() => {
                        snapshotToDelete = snap;
                      }}
                    >
                      <Icon name="trash" size={13} />
                    </Button>
                  </Tooltip>
                {/if}
              </div>
            </div>
          {/each}
        </div>

        {#if filteredSnapshots.length > 8 && !historySearchQuery.trim()}
          <div class="flex justify-center pt-0.5">
            <Button
              variant="ghost"
              size="sm"
              onclick={() => (showAllSnapshots = !showAllSnapshots)}
            >
              <span>
                {showAllSnapshots
                  ? t('gateway.history.showLess')
                  : t('gateway.history.showAll', { count: filteredSnapshots.length })}
              </span>
            </Button>
          </div>
        {/if}
      {/if}
    </div>
  </div>
</Card>

<!-- Create Manual Checkpoint Modal -->
<Modal
  bind:open={showCheckpointModal}
  title={t('gateway.history.checkpointModalTitle')}
  description={t('gateway.history.checkpointModalDesc')}
  size="sm"
  testId="config-checkpoint-modal"
>
  <form
    class="flex flex-col gap-3"
    onsubmit={(e: SubmitEvent) => {
      e.preventDefault();
      void createCheckpoint();
    }}
  >
    <div class="flex flex-col gap-1">
      <label for="checkpoint-label-input" class="text-xs font-medium text-foreground">
        {t('gateway.history.labelField')}
      </label>
      <Input
        id="checkpoint-label-input"
        bind:value={checkpointLabel}
        class="h-[var(--density-control-height-sm)] text-xs"
        placeholder={t('gateway.history.labelPlaceholder')}
      />
    </div>
    <div class="flex flex-col gap-1">
      <label for="checkpoint-note-input" class="text-xs font-medium text-foreground">
        {t('gateway.history.noteField')}
      </label>
      <Textarea
        id="checkpoint-note-input"
        bind:value={checkpointNote}
        rows={3}
        placeholder={t('gateway.history.notePlaceholder')}
      />
    </div>
  </form>
  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isCreatingCheckpoint}
      onclick={() => (showCheckpointModal = false)}
    >
      {t('common.cancel')}
    </Button>
    <Button
      variant="soft"
      size="sm"
      loading={isCreatingCheckpoint}
      onclick={() => void createCheckpoint()}
    >
      <Icon name="plus" size={13} />
      <span>{t('gateway.history.saveCheckpointBtn')}</span>
    </Button>
  {/snippet}
</Modal>

<ConfigDiffModal
  bind:open={showDiffModal}
  {snapshots}
  initialBaseId={diffInitialBaseId}
  initialTargetId={diffInitialTargetId}
  onRequestRollback={(snapshotId) => {
    void promptRollbackToSnapshot(snapshotId);
  }}
/>

<!-- Snapshot Inspection Modal -->
<Modal
  bind:open={showSnapshotViewModal}
  title={t('gateway.history.modalViewTitle')}
  size="lg"
  onclose={() => {
    viewedSnapshot = null;
  }}
>
  {#if viewedSnapshot}
    <div class="flex flex-col gap-3">
      <div class="flex flex-wrap items-center gap-2 text-xs">
        <span class="font-mono font-semibold text-foreground">
          {formatLocalTime(viewedSnapshot.timestamp_epoch_s)}
        </span>
        <Badge variant={viewedSnapshot.is_active ? 'success' : 'neutral'} size="sm">
          {viewedSnapshot.is_active
            ? t('gateway.history.versionActive')
            : getTriggerLabel(viewedSnapshot.trigger_kind)}
        </Badge>
        <code class="font-mono text-[11px] text-muted-fg">
          #{viewedSnapshot.config_hash.slice(0, 12)}
        </code>
      </div>

      <div
        class="flex flex-col gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background p-3"
      >
        <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div class="flex flex-col gap-1">
            <label for="snapshot-edit-label" class="text-[11px] font-medium text-muted-fg">
              {t('gateway.history.labelField')}
            </label>
            <Input
              id="snapshot-edit-label"
              bind:value={editingNoteLabel}
              class="h-[var(--density-control-height-sm)] text-xs"
              placeholder={t('gateway.history.labelPlaceholder')}
            />
          </div>
          <div class="flex flex-col gap-1">
            <label for="snapshot-edit-note" class="text-[11px] font-medium text-muted-fg">
              {t('gateway.history.noteField')}
            </label>
            <Input
              id="snapshot-edit-note"
              bind:value={editingNoteText}
              class="h-[var(--density-control-height-sm)] text-xs"
              placeholder={t('gateway.history.notePlaceholder')}
            />
          </div>
        </div>
        <div class="flex justify-end">
          <Button
            variant="secondary"
            size="sm"
            loading={isSavingSnapshotMetadata}
            onclick={() => void saveViewedSnapshotMetadata()}
          >
            {t('gateway.history.saveMetadataBtn')}
          </Button>
        </div>
      </div>

      <div
        class="max-h-[340px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
      >
        <CodeHighlight
          code={viewedSnapshot.caddyfile_preview || '# Empty Caddyfile'}
          language="caddyfile"
        />
      </div>
    </div>
  {/if}
  {#snippet footer()}
    {#if viewedSnapshot && !viewedSnapshot.is_active}
      <Button
        variant="soft"
        size="sm"
        onclick={() => {
          const snap = viewedSnapshot;
          showSnapshotViewModal = false;
          if (snap) {
            rollbackTargetSnapshot = snap;
            showRollbackConfirmModal = true;
          }
        }}
      >
        <Icon name="rotate-cw" size={13} />
        <span>{t('gateway.history.rollbackAction')}</span>
      </Button>
    {/if}
    <Button
      variant="primary"
      size="sm"
      onclick={() => {
        showSnapshotViewModal = false;
      }}
    >
      {t('gateway.closeButton')}
    </Button>
  {/snippet}
</Modal>

<SavedConfigModal
  bind:open={showSaveConfigModal}
  mode={saveConfigMode}
  onsaved={async () => {
    await loadSavedConfigs();
  }}
/>

<!-- View Saved Config Modal -->
<Modal
  bind:open={showSavedViewModal}
  title={viewedSavedConfig
    ? t('gateway.saved.viewModalTitle', { name: viewedSavedConfig.name })
    : t('gateway.inspectConfig')}
  size="lg"
  onclose={() => {
    viewedSavedConfig = null;
  }}
>
  {#if viewedSavedConfig}
    <div class="flex flex-col gap-3">
      <div class="flex flex-wrap items-center gap-2 text-xs">
        <Badge variant="neutral" size="sm">
          {viewedSavedConfig.source_format === 'json' ? 'JSON' : 'Caddyfile'}
        </Badge>
        <span class="font-mono text-muted-fg">
          {formatLocalTime(viewedSavedConfig.updated_at_epoch_s)}
        </span>
        {#if viewedSavedConfig.description}
          <span class="text-secondary-fg">{viewedSavedConfig.description}</span>
        {/if}
      </div>
      <div
        class="max-h-[380px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
      >
        <CodeHighlight
          code={viewedSavedConfig.raw_content}
          language={viewedSavedConfig.source_format === 'json' ? 'json' : 'caddyfile'}
        />
      </div>
    </div>
  {/if}
  {#snippet footer()}
    {#if viewedSavedConfig}
      <Button
        variant="soft"
        size="sm"
        loading={isApplyingSavedId === viewedSavedConfig.id}
        onclick={() => {
          const cfg = viewedSavedConfig;
          showSavedViewModal = false;
          if (cfg) void applySavedConfig(cfg.id);
        }}
      >
        <Icon name="play" size={13} />
        <span>{t('gateway.saved.applyAction')}</span>
      </Button>
    {/if}
    <Button
      variant="primary"
      size="sm"
      onclick={() => {
        showSavedViewModal = false;
      }}
    >
      {t('gateway.closeButton')}
    </Button>
  {/snippet}
</Modal>

<!-- Delete Saved Config Confirm Modal -->
<Modal
  open={Boolean(savedConfigToDelete)}
  title={savedConfigToDelete
    ? t('gateway.saved.deleteConfirmTitle', { name: savedConfigToDelete.name })
    : ''}
  description={t('gateway.saved.deleteConfirmDesc')}
  size="sm"
  onclose={() => {
    savedConfigToDelete = null;
  }}
>
  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isDeletingSaved}
      onclick={() => {
        savedConfigToDelete = null;
      }}
    >
      {t('common.cancel')}
    </Button>
    <Button
      variant="danger"
      size="sm"
      loading={isDeletingSaved}
      onclick={() => void confirmDeleteSavedConfig()}
    >
      {t('common.delete')}
    </Button>
  {/snippet}
</Modal>

<!-- Delete History Snapshot Confirm Modal -->
<Modal
  open={Boolean(snapshotToDelete)}
  title={t('gateway.history.deleteConfirmTitle')}
  description={t('gateway.history.deleteConfirmDesc')}
  size="sm"
  onclose={() => {
    snapshotToDelete = null;
  }}
>
  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isDeletingSnapshot}
      onclick={() => {
        snapshotToDelete = null;
      }}
    >
      {t('common.cancel')}
    </Button>
    <Button
      variant="danger"
      size="sm"
      loading={isDeletingSnapshot}
      onclick={() => void confirmDeleteSnapshot()}
    >
      {t('common.delete')}
    </Button>
  {/snippet}
</Modal>

<ConfigRollbackModal
  bind:open={showRollbackConfirmModal}
  targetSnapshot={rollbackTargetSnapshot}
  {snapshots}
  currentRoutes={routeService.routes}
  isSubmitting={isRollingBack}
  onclose={() => {
    rollbackTargetSnapshot = null;
  }}
  onconfirm={(opts) => {
    if (rollbackTargetSnapshot) {
      void executeRollbackToSnapshot(
        rollbackTargetSnapshot.id,
        false,
        opts.createCheckpoint,
        opts.restoreFirewallRules
      );
    }
  }}
/>

<!-- Inspect Caddyfile Modal -->
<Modal
  bind:open={showInspectModal}
  title={t('gateway.inspectConfig')}
  description={t('gateway.configDesc')}
  size="lg"
>
  <div class="flex flex-col gap-3.5">
    <div class="flex flex-wrap items-center gap-2">
      <Badge variant="info" size="sm">
        {activeInspection?.mode ?? 'locops_managed'}
      </Badge>
      <span
        class="rounded-full border border-border-subtle bg-surface px-2.5 py-0.5 text-xs text-secondary-fg"
      >
        {t('gateway.routesDiscovered', {
          count: activeInspection?.discovered_routes.length ?? 0,
        })}
      </span>
      <span
        class="rounded-full border border-border-subtle bg-surface px-2.5 py-0.5 text-xs text-secondary-fg"
      >
        {t('gateway.directivesPreserved', {
          count: readableInspectDirectives.length,
        })}
      </span>
    </div>

    {#if readableInspectDirectives.length > 0}
      <div
        class="flex flex-col gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3"
      >
        <span class="text-xs font-semibold text-secondary-fg">
          {t('gateway.preservedDirectives')}:
        </span>
        <div class="flex flex-wrap gap-1.5">
          {#each readableInspectDirectives as item, dirIdx (item.directive + '-' + dirIdx)}
            <span
              class="inline-flex items-center gap-1.5 rounded-[var(--radius-xs)] border border-border bg-background px-2 py-0.5 text-[11px]"
            >
              {#if item.scope}
                <Badge variant="neutral" size="sm">
                  {item.scope === 'global' ? t('gateway.directiveScopeGlobal') : item.scope}
                </Badge>
              {/if}
              <code class="font-mono text-foreground">{item.directive}</code>
            </span>
          {/each}
        </div>
      </div>
    {/if}

    <div
      class="max-h-[380px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
    >
      <CodeHighlight
        code={activeInspection?.raw_content ?? '# No active Caddyfile'}
        language="auto"
      />
    </div>
  </div>

  {#snippet footer()}
    <Button variant="secondary" size="sm" onclick={copyActiveCaddyfile}>
      <Icon name="copy" size={14} />
      <span>{t('gateway.copyConfig')}</span>
    </Button>
    <Button
      variant="primary"
      size="sm"
      onclick={() => {
        showInspectModal = false;
      }}
    >
      {t('gateway.closeButton')}
    </Button>
  {/snippet}
</Modal>

<!-- Import External Config Modal -->
<Modal
  bind:open={showImportModal}
  title={t('gateway.importModalTitle')}
  description={t('gateway.importModalDesc')}
  size="lg"
>
  <div class="flex flex-col gap-3.5">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-secondary-fg">{t('gateway.formatLabel')}:</span>
        <div
          class="inline-flex h-[var(--density-control-height-sm)] items-center gap-0.5 rounded-[var(--radius-sm)] border border-border bg-background p-0.5"
        >
          <button
            type="button"
            disabled={isConvertingImport || isPreviewing}
            onclick={() => void switchImportFormat('caddyfile')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              importFormat === 'caddyfile'
                ? 'bg-accent text-accent-fg'
                : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddyfile
          </button>
          <button
            type="button"
            disabled={isConvertingImport || isPreviewing}
            onclick={() => void switchImportFormat('json')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              importFormat === 'json'
                ? 'bg-accent text-accent-fg'
                : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddy JSON
          </button>
        </div>

        {#if isConvertingImport}
          <span class="inline-flex items-center gap-1.5 text-xs text-muted-fg">
            <Icon name="refresh-cw" size={12} class="animate-spin" />
            <span>{t('gateway.saved.converting')}</span>
          </span>
        {/if}

        {#if importFormat === 'json'}
          <Button
            variant="outline"
            size="sm"
            onclick={formatJsonInput}
            disabled={!importContent.trim()}
          >
            {t('common.formatJson')}
          </Button>
        {/if}
      </div>

      <Button variant="secondary" size="sm" onclick={loadFromActiveCaddy} disabled={isPreviewing}>
        {t('common.loadFromCaddy')}
      </Button>
    </div>

    {#if pendingImportLossy}
      <div
        role="alert"
        class="flex flex-col gap-2 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs text-warning-fg"
      >
        <div class="flex items-center gap-2 font-semibold">
          <Icon name="alert-triangle" size={14} class="shrink-0" />
          <span>{t('gateway.saved.lossyWarningTitle')}</span>
        </div>
        <ul class="m-0 list-disc space-y-0.5 pl-4 text-[11px]">
          {#each pendingImportLossy.warnings as warn, idx (`import-lossy-${idx}`)}
            <li>{warn}</li>
          {/each}
        </ul>
        <div class="flex flex-wrap items-center gap-2 pt-1">
          <Button variant="soft" size="sm" onclick={confirmImportLossyConversion}>
            {t('gateway.saved.lossyWarningConfirm')}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onclick={() => {
              pendingImportLossy = null;
            }}
          >
            {t('gateway.saved.lossyWarningCancel')}
          </Button>
        </div>
      </div>
    {/if}

    {#if importOfflineNotice}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg/70 px-3 py-2 text-[11px] text-info-fg"
      >
        <Icon name="alert-circle" size={13} class="shrink-0" />
        <span>{importOfflineNotice}</span>
      </div>
    {/if}

    {#if hasRedactedPlaceholders}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg/70 px-3 py-2 text-[11px] text-info-fg"
      >
        <Icon name="shield" size={13} class="shrink-0" />
        <span>{t('gateway.redactedSecretsPreserveHint')}</span>
      </div>
    {/if}

    <CodeEditor
      rows={9}
      language={importFormat === 'json' ? 'json' : 'caddyfile'}
      bind:value={importContent}
      placeholder={importFormat === 'caddyfile'
        ? 'mysite.local {\n    reverse_proxy 127.0.0.1:3000\n    encode gzip\n}'
        : '{\n  "apps": {\n    "http": { ... }\n  }\n}'}
    />

    <div class="flex items-center justify-start">
      <Button
        variant="secondary"
        size="sm"
        onclick={previewImport}
        loading={isPreviewing}
        disabled={!importContent.trim()}
      >
        <Icon name="alert-circle" size={14} />
        <span>{t('gateway.previewButton')}</span>
      </Button>
    </div>

    {#if importPreview}
      <div
        class={cn(
          'flex flex-col gap-2.5 rounded-[var(--radius-md)] border p-3.5',
          importPreview.validation.is_valid
            ? 'border-border bg-surface'
            : 'border-danger-border bg-danger-bg/40'
        )}
      >
        <div class="flex flex-wrap items-center gap-2">
          <Badge variant={importPreview.validation.is_valid ? 'success' : 'danger'} size="sm">
            {importPreview.validation.is_valid
              ? t('gateway.validationPassed')
              : t('gateway.validationFailed')}
          </Badge>
          <span class="text-xs text-secondary-fg">
            {t('gateway.routesDiscovered', { count: importPreview.imported_routes.length })}
          </span>
          <span class="text-xs text-secondary-fg">
            {t('gateway.directivesPreserved', {
              count: readableImportDirectives.length,
            })}
          </span>
        </div>

        {#if !importPreview.validation.is_valid}
          <div class="flex flex-col gap-1">
            {#each importPreview.validation.diagnostics as err, errIdx (err + '-' + errIdx)}
              <div class="flex items-center gap-1.5 text-xs text-danger-fg">
                <Icon name="alert-triangle" size={13} />
                <span>{err}</span>
              </div>
            {/each}
          </div>
        {/if}

        {#if importPreview.imported_routes.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-xs font-semibold text-muted-fg">{t('gateway.routesToImport')}</span>
            <div class="flex flex-wrap gap-1.5">
              {#each importPreview.imported_routes as r (r.id || r.domain)}
                <div
                  class="inline-flex items-center gap-1.5 rounded-[var(--radius-xs)] border border-border bg-background px-2 py-1 font-mono text-xs"
                >
                  <span class="font-medium text-foreground">{r.domain}</span>
                  <span class="text-muted-fg">→</span>
                  <span class="text-secondary-fg">{r.target.host}:{r.target.port}</span>
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if readableImportDirectives.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-xs font-semibold text-muted-fg">
              {t('gateway.preservedDirectivesHeader')}
            </span>
            <div class="flex flex-wrap gap-1.5">
              {#each readableImportDirectives as item, dIdx (item.directive + '-' + dIdx)}
                <span
                  class="inline-flex items-center gap-1.5 rounded-[var(--radius-xs)] border border-border bg-background px-2 py-0.5 text-[11px]"
                >
                  {#if item.scope}
                    <Badge variant="neutral" size="sm">
                      {item.scope === 'global' ? t('gateway.directiveScopeGlobal') : item.scope}
                    </Badge>
                  {/if}
                  <code class="font-mono text-foreground">{item.directive}</code>
                </span>
              {/each}
            </div>
          </div>
        {/if}
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <Button
      variant="ghost"
      size="sm"
      onclick={() => {
        showImportModal = false;
      }}
    >
      {t('gateway.cancelButton')}
    </Button>
    <Button
      variant="primary"
      size="sm"
      loading={isApplying}
      onclick={applyImport}
      disabled={!importPreview || !importPreview.validation.is_valid || isApplying}
    >
      {#if !isApplying}
        <Icon name="check" size={14} />
      {/if}
      <span>{isApplying ? t('gateway.operating') : t('gateway.applyButton')}</span>
    </Button>
  {/snippet}
</Modal>
