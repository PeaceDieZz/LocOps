<script lang="ts">
  import { untrack } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { localizationStore, formatAppError, t } from '../i18n/localizationService.svelte';
  import { isTauriEnvironment } from '../layout/window';
  import { Button, Icon, Modal, Select, Skeleton, Tooltip } from '../ui';
  import ConfigDiffViewer from './ConfigDiffViewer.svelte';
  import type { ConfigDiffReport, GatewayConfigSnapshotSummary } from '../../types/gateway';
  import type { SelectOption } from '../../types/tokens';

  const LIVE_SENTINEL = '__live__';

  interface Props {
    open?: boolean;
    snapshots: GatewayConfigSnapshotSummary[];
    initialBaseId?: string | null;
    initialTargetId?: string | null;
    onclose?: () => void;
    onRequestRollback?: (snapshotId: string) => void;
  }

  let {
    open = $bindable(false),
    snapshots,
    initialBaseId = null,
    initialTargetId = null,
    onclose,
    onRequestRollback,
  }: Props = $props();

  let baseSelection = $state<string>(LIVE_SENTINEL);
  let targetSelection = $state<string>(LIVE_SENTINEL);
  let diffReport = $state<ConfigDiffReport | null>(null);
  let isLoading = $state(false);
  let errorMessage = $state<string | null>(null);
  let diffSeq = 0;

  function formatLocalTime(epochS: number): string {
    if (!epochS) return '—';
    return new Intl.DateTimeFormat(localizationStore.locale || undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(epochS * 1000));
  }

  const versionOptions = $derived<SelectOption[]>([
    {
      value: LIVE_SENTINEL,
      label: t('gateway.diff.liveStateOption'),
    },
    ...snapshots.map((snap) => {
      const labelPart = snap.label
        ? `${snap.label}`
        : t(`gateway.history.trigger.${snap.trigger_kind}`);
      return {
        value: snap.id,
        label: `${formatLocalTime(snap.timestamp_epoch_s)} · ${labelPart}`,
      };
    }),
  ]);

  function swapDirection(): void {
    const prevBase = baseSelection;
    baseSelection = targetSelection;
    targetSelection = prevBase;
  }

  async function fetchDiff(baseVal: string, targetVal: string): Promise<void> {
    if (!isTauriEnvironment()) return;
    const reqId = ++diffSeq;
    isLoading = true;
    errorMessage = null;
    try {
      const report = await invoke<ConfigDiffReport>('gateway_diff_config_snapshots', {
        baseSnapshotId: baseVal === LIVE_SENTINEL ? null : baseVal,
        targetSnapshotId: targetVal === LIVE_SENTINEL ? null : targetVal,
      });
      if (reqId === diffSeq) {
        diffReport = report;
      }
    } catch (err: unknown) {
      if (reqId === diffSeq) {
        errorMessage = formatAppError(err);
      }
    } finally {
      if (reqId === diffSeq) {
        isLoading = false;
      }
    }
  }

  $effect(() => {
    const isOpen = open;
    const initBase = initialBaseId;
    const initTarget = initialTargetId;
    if (!isOpen) return;

    untrack(() => {
      baseSelection = initBase ?? snapshots[0]?.id ?? LIVE_SENTINEL;
      targetSelection = initTarget ?? LIVE_SENTINEL;
    });
  });

  $effect(() => {
    if (!open) return;
    const b = baseSelection;
    const tgt = targetSelection;
    void fetchDiff(b, tgt);
  });

  const canRestoreBase = $derived(
    Boolean(
      onRequestRollback &&
      baseSelection !== LIVE_SENTINEL &&
      targetSelection === LIVE_SENTINEL &&
      diffReport?.has_changes
    )
  );
</script>

<Modal
  bind:open
  title={t('gateway.diff.modalTitle')}
  size="xl"
  testId="config-diff-modal"
  {onclose}
>
  <div class="flex flex-col gap-4">
    <!-- Version Comparison Selectors -->
    <div
      class="grid grid-cols-1 items-end gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-background p-3 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]"
    >
      <div class="flex flex-col gap-1">
        <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
          {t('gateway.diff.baseLabel')}
        </span>
        <Select
          bind:value={baseSelection}
          items={versionOptions}
          size="sm"
          ariaLabel={t('gateway.diff.baseLabel')}
          testId="config-diff-base-select"
        />
      </div>

      <Tooltip text={t('gateway.diff.swapSides')}>
        <Button
          variant="outline"
          size="icon"
          ariaLabel={t('gateway.diff.swapSides')}
          onclick={swapDirection}
          testId="config-diff-swap-btn"
        >
          <Icon name="rotate-cw" size={13} />
        </Button>
      </Tooltip>

      <div class="flex flex-col gap-1">
        <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
          {t('gateway.diff.targetLabel')}
        </span>
        <Select
          bind:value={targetSelection}
          items={versionOptions}
          size="sm"
          ariaLabel={t('gateway.diff.targetLabel')}
          testId="config-diff-target-select"
        />
      </div>
    </div>

    {#if errorMessage}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={14} class="shrink-0" />
        <span>{errorMessage}</span>
      </div>
    {:else if isLoading && !diffReport}
      <div class="flex flex-col gap-2" aria-busy="true">
        <div class="flex gap-2">
          <Skeleton width="110px" height="22px" rounded="999px" />
          <Skeleton width="130px" height="22px" rounded="999px" />
        </div>
        <Skeleton width="100%" height="180px" />
      </div>
    {:else if diffReport}
      <ConfigDiffViewer diff={diffReport} />
    {:else}
      <p class="m-0 py-4 text-center text-xs text-muted-fg">
        {t('gateway.diff.selectHint')}
      </p>
    {/if}
  </div>

  {#snippet footer()}
    {#if canRestoreBase && onRequestRollback}
      <Button
        variant="soft"
        size="sm"
        onclick={() => {
          const snapId = baseSelection;
          open = false;
          onclose?.();
          onRequestRollback(snapId);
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
        open = false;
        onclose?.();
      }}
    >
      {t('common.close')}
    </Button>
  {/snippet}
</Modal>
