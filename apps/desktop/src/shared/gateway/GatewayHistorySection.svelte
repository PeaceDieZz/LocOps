<script lang="ts">
  import { localizationStore, t, formatAppError } from '../i18n/localizationService.svelte';
  import {
    Badge,
    Button,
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
  import { gatewayConfigService } from './gatewayConfigService.svelte';
  import ConfigDiffModal from './ConfigDiffModal.svelte';
  import {
    formatGatewayLocalTime,
    formatSnapshotNote,
    getSnapshotTriggerLabel,
  } from './snapshotDisplay';
  import type {
    GatewayConfigSnapshotEntry,
    GatewayConfigSnapshotSummary,
  } from '../../types/gateway';

  interface Props {
    snapshots: GatewayConfigSnapshotSummary[];
    isLoadingSnapshots: boolean;
    isRollingBack: boolean;
    isApplyingSaved?: boolean;
    onReloadSnapshots: () => Promise<void> | void;
    onRequestRollback: (snapshotId: string) => Promise<void> | void;
    onInspectRollback: (snapshot: GatewayConfigSnapshotEntry) => void;
  }

  let {
    snapshots,
    isLoadingSnapshots,
    isRollingBack,
    isApplyingSaved = false,
    onReloadSnapshots,
    onRequestRollback,
    onInspectRollback,
  }: Props = $props();

  let viewedSnapshot = $state<GatewayConfigSnapshotEntry | null>(null);
  let showSnapshotViewModal = $state(false);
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

  const filteredSnapshots = $derived.by(() => {
    const q = historySearchQuery.trim().toLowerCase();
    if (!q) return snapshots;
    return snapshots.filter((snap) => {
      const timeStr = formatGatewayLocalTime(
        snap.timestamp_epoch_s,
        localizationStore.locale
      ).toLowerCase();
      const triggerStr = getSnapshotTriggerLabel(snap.trigger_kind, t).toLowerCase();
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

  async function inspectSnapshot(snapshotId: string): Promise<void> {
    try {
      const entry = await gatewayConfigService.getConfigSnapshot(snapshotId);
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
      await gatewayConfigService.createConfigCheckpoint(
        checkpointLabel.trim() || null,
        checkpointNote.trim() || null
      );
      notificationService.success(t('gateway.history.checkpointSuccess'));
      showCheckpointModal = false;
      checkpointLabel = '';
      checkpointNote = '';
      await onReloadSnapshots();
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
      const updated = await gatewayConfigService.updateSnapshotMetadata(
        viewedSnapshot.id,
        editingNoteLabel.trim() || null,
        noteToSave
      );
      viewedSnapshot = updated;
      viewingOriginalNote = updated.note ?? '';
      viewingInitialLocalizedNote = updated.note ? formatSnapshotNote(updated.note, t) : '';
      editingNoteText = viewingInitialLocalizedNote;
      notificationService.success(t('gateway.history.metadataSuccess'));
      await onReloadSnapshots();
    } catch (err: unknown) {
      notificationService.error(t('gateway.history.metadataFailed'), formatAppError(err));
    } finally {
      isSavingSnapshotMetadata = false;
    }
  }

  async function confirmDeleteSnapshot(): Promise<void> {
    if (!snapshotToDelete || isDeletingSnapshot) return;
    isDeletingSnapshot = true;
    try {
      await gatewayConfigService.deleteConfigSnapshot(snapshotToDelete.id);
      notificationService.success(t('gateway.history.deleteSuccess'));
      snapshotToDelete = null;
      await onReloadSnapshots();
    } catch (err: unknown) {
      notificationService.error(t('gateway.history.deleteFailed'), formatAppError(err));
    } finally {
      isDeletingSnapshot = false;
    }
  }
</script>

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
          diffInitialBaseId = snapshots.find((s) => !s.is_active)?.id ?? snapshots[0]?.id ?? null;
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
          onclick={() => void onReloadSnapshots()}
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
                {formatGatewayLocalTime(snap.timestamp_epoch_s, localizationStore.locale)}
              </span>
              {#if snap.is_active}
                <Badge variant="success" size="sm" dot>
                  {t('gateway.history.versionActive')}
                </Badge>
              {/if}
              <Badge variant="neutral" size="sm">
                {getSnapshotTriggerLabel(snap.trigger_kind, t)}
              </Badge>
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
            <Button variant="ghost" size="sm" onclick={() => void inspectSnapshot(snap.id)}>
              <Icon name="eye" size={12} />
              <span>{t('gateway.history.viewSnapshot')}</span>
            </Button>
            {#if !snap.is_active}
              <Button
                variant="outline"
                size="sm"
                disabled={isRollingBack || isApplyingSaved}
                onclick={() => void onRequestRollback(snap.id)}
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
        <Button variant="ghost" size="sm" onclick={() => (showAllSnapshots = !showAllSnapshots)}>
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
    void onRequestRollback(snapshotId);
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
          {formatGatewayLocalTime(viewedSnapshot.timestamp_epoch_s, localizationStore.locale)}
        </span>
        <Badge variant={viewedSnapshot.is_active ? 'success' : 'neutral'} size="sm">
          {viewedSnapshot.is_active
            ? t('gateway.history.versionActive')
            : getSnapshotTriggerLabel(viewedSnapshot.trigger_kind, t)}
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
            onInspectRollback(snap);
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
