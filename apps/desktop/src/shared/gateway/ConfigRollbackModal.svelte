<script lang="ts">
  import { untrack } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { localizationStore, formatAppError, t } from '../i18n/localizationService.svelte';
  import { isTauriEnvironment } from '../layout/window';
  import { firewallService } from '../firewall/firewallService.svelte';
  import { Button, Checkbox, CodeHighlight, Icon, Modal, Skeleton, Tabs } from '../ui';
  import ConfigDiffViewer from './ConfigDiffViewer.svelte';
  import type {
    ConfigDiffReport,
    GatewayConfigSnapshotEntry,
    GatewayConfigSnapshotSummary,
  } from '../../types/gateway';
  import type { Route } from '../../types/route';

  interface Props {
    open?: boolean;
    targetSnapshot: GatewayConfigSnapshotEntry | null;
    snapshots?: GatewayConfigSnapshotSummary[];
    currentRoutes?: Route[];
    isSubmitting?: boolean;
    onclose?: () => void;
    onconfirm?: (options: {
      createCheckpoint: boolean;
      restoreFirewallRules: boolean;
    }) => Promise<void> | void;
  }

  let {
    open = $bindable(false),
    targetSnapshot,
    snapshots = [],
    currentRoutes: _currentRoutes = [],
    isSubmitting = false,
    onclose,
    onconfirm,
  }: Props = $props();

  let activeTab = $state<'diff' | 'caddyfile'>('diff');
  let diffReport = $state<ConfigDiffReport | null>(null);
  let isLoadingDiff = $state(false);
  let diffError = $state<string | null>(null);
  let createCheckpointBeforeRollback = $state(true);
  let restoreFirewallRules = $state(true);
  let diffSeq = 0;

  const currentStateAlreadySaved = $derived.by(() => {
    const report = diffReport;
    return report ? snapshots.some((s) => s.config_hash === report.base_hash) : false;
  });

  const missingFirewallPorts = $derived.by(() => {
    const targetRules = targetSnapshot?.state_snapshot?.route_firewall_rules ?? [];
    if (targetRules.length === 0) return [] as number[];
    const ports: number[] = [];
    for (const rule of targetRules) {
      const exists = firewallService.managedRules.some((r) => r.ruleId === rule.rule_id);
      if (!exists && !ports.includes(rule.port)) {
        ports.push(rule.port);
      }
    }
    return ports.sort((a, b) => a - b);
  });

  function formatSnapshotLocalTime(epochS: number): string {
    if (!epochS) return '—';
    return new Intl.DateTimeFormat(localizationStore.locale || undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(new Date(epochS * 1000));
  }

  async function loadRollbackDiff(snapshotId: string): Promise<void> {
    if (!isTauriEnvironment()) return;
    const reqId = ++diffSeq;
    isLoadingDiff = true;
    diffError = null;
    try {
      const report = await invoke<ConfigDiffReport>('gateway_diff_config_snapshots', {
        baseSnapshotId: null,
        targetSnapshotId: snapshotId,
      });
      if (reqId === diffSeq) {
        diffReport = report;
      }
    } catch (err: unknown) {
      if (reqId === diffSeq) {
        diffError = formatAppError(err);
      }
    } finally {
      if (reqId === diffSeq) {
        isLoadingDiff = false;
      }
    }
  }

  $effect(() => {
    if (!open || !targetSnapshot) {
      diffReport = null;
      diffError = null;
      activeTab = 'diff';
      createCheckpointBeforeRollback = true;
      restoreFirewallRules = true;
      return;
    }
    createCheckpointBeforeRollback = true;
    restoreFirewallRules = true;
    const id = targetSnapshot.id;
    untrack(() => {
      void loadRollbackDiff(id);
      if (isTauriEnvironment()) {
        void firewallService.refresh();
      }
    });
  });
</script>

<Modal
  bind:open
  title={t('gateway.rollbackModal.title')}
  size="lg"
  testId="config-rollback-modal"
  {onclose}
>
  {#if targetSnapshot}
    <div class="flex flex-col gap-3.5">
      <div class="flex flex-wrap items-center gap-2 text-xs text-muted-fg">
        <span class="font-mono font-medium text-foreground">
          {formatSnapshotLocalTime(targetSnapshot.timestamp_epoch_s)}
        </span>
        {#if targetSnapshot.label}
          <span class="font-medium text-foreground">{targetSnapshot.label}</span>
        {/if}
        <code class="font-mono text-[11px]">#{targetSnapshot.config_hash.slice(0, 10)}</code>
      </div>

      <!-- Warning Banner -->
      <div
        role="alert"
        class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs leading-relaxed text-warning-fg"
      >
        <Icon name="alert-triangle" size={15} class="mt-0.5 shrink-0" />
        <span>
          {#if currentStateAlreadySaved}
            {t('gateway.rollbackModal.warningAlreadySaved')}
          {:else if createCheckpointBeforeRollback}
            {t('gateway.rollbackModal.warning')}
          {:else}
            {t('gateway.rollbackModal.warningNoCheckpoint')}
          {/if}
        </span>
      </div>

      {#if diffReport && !currentStateAlreadySaved}
        <div class="rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2">
          <Checkbox
            bind:checked={createCheckpointBeforeRollback}
            label={t('gateway.rollbackModal.createCheckpointCheckbox')}
          />
        </div>
      {/if}

      {#if missingFirewallPorts.length > 0}
        <div
          class="flex flex-col gap-1 rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2"
        >
          <Checkbox
            bind:checked={restoreFirewallRules}
            label={t('gateway.rollbackModal.restoreFirewallCheckbox', {
              ports: missingFirewallPorts.join(', '),
            })}
          />
          <span class="pl-6 text-[11px] text-muted-fg">
            {t('gateway.rollbackModal.restoreFirewallHint')}
          </span>
        </div>
      {/if}

      <Tabs
        bind:activeId={activeTab}
        size="sm"
        variant="segmented"
        ariaLabel={t('gateway.diff.tabsLabel')}
        items={[
          { id: 'diff', label: t('gateway.rollbackModal.tabDiff') },
          { id: 'caddyfile', label: t('gateway.rollbackModal.tabCaddyfile') },
        ]}
      />

      {#if activeTab === 'diff'}
        {#if diffError}
          <div
            role="alert"
            class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
          >
            <Icon name="alert-triangle" size={14} class="shrink-0" />
            <span>{diffError}</span>
          </div>
        {:else if isLoadingDiff && !diffReport}
          <div class="flex flex-col gap-2" aria-busy="true">
            <Skeleton width="180px" height="22px" rounded="999px" />
            <Skeleton width="100%" height="140px" />
          </div>
        {:else if diffReport}
          <ConfigDiffViewer diff={diffReport} testId="rollback-diff-viewer" />
        {/if}
      {:else}
        <div
          class="max-h-72 overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3"
        >
          <CodeHighlight
            code={targetSnapshot.caddyfile_preview || '# Empty Caddyfile'}
            language="caddyfile"
          />
        </div>
      {/if}
    </div>
  {/if}

  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isSubmitting}
      onclick={() => {
        open = false;
        onclose?.();
      }}
    >
      {t('gateway.cancelButton')}
    </Button>
    <Button
      variant="primary"
      size="sm"
      loading={isSubmitting}
      disabled={!targetSnapshot || isSubmitting}
      onclick={() =>
        void onconfirm?.({
          createCheckpoint: currentStateAlreadySaved ? false : createCheckpointBeforeRollback,
          restoreFirewallRules: missingFirewallPorts.length > 0 ? restoreFirewallRules : false,
        })}
    >
      {t('gateway.rollbackModal.confirm')}
    </Button>
  {/snippet}
</Modal>
