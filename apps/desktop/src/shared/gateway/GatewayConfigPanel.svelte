<script lang="ts">
  import { onMount } from 'svelte';
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { Badge, Button, Card, CodeHighlight, Icon, Modal } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { firewallService } from '../firewall/firewallService.svelte';
  import { gatewayConfigService } from './gatewayConfigService.svelte';
  import ConfigRollbackModal from './ConfigRollbackModal.svelte';
  import GatewayHistorySection from './GatewayHistorySection.svelte';
  import GatewayImportConfigModal from './GatewayImportConfigModal.svelte';
  import GatewaySavedConfigsSection from './GatewaySavedConfigsSection.svelte';
  import { formatPreservedDirectives, formatRollbackOutcomeMessage } from './snapshotDisplay';
  import type {
    CaddyConfigInspection,
    CaddyDiscoveryResult,
    GatewayConfigSnapshotEntry,
    GatewayConfigSnapshotSummary,
    SavedConfigSummary,
  } from '../../types/gateway';

  interface Props {
    discovery: CaddyDiscoveryResult | null;
    onConfigChanged?: () => Promise<void> | void;
  }

  let { discovery, onConfigChanged }: Props = $props();

  let activeInspection = $state<CaddyConfigInspection | null>(null);
  let showInspectModal = $state(false);
  let showImportModal = $state(false);
  let isInspecting = $state(false);

  let snapshots = $state<GatewayConfigSnapshotSummary[]>([]);
  let isLoadingSnapshots = $state(false);
  let savedConfigs = $state<SavedConfigSummary[]>([]);
  let isLoadingSaved = $state(false);

  let rollbackTargetSnapshot = $state<GatewayConfigSnapshotEntry | null>(null);
  let showRollbackConfirmModal = $state(false);
  let isRollingBack = $state(false);
  let isApplyingSaved = $state(false);

  let undoBanner = $state<{
    previousSnapshotId: string;
  } | null>(null);

  const activeSnapshotSummary = $derived(snapshots.find((s) => s.is_active) ?? null);
  const readableInspectDirectives = $derived(
    formatPreservedDirectives(activeInspection?.unmanaged_directives ?? [])
  );

  async function loadSavedConfigs(): Promise<void> {
    isLoadingSaved = true;
    try {
      savedConfigs = await gatewayConfigService.listSavedConfigs();
    } catch {
      // Non-fatal in non-Tauri environments
    } finally {
      isLoadingSaved = false;
    }
  }

  async function loadSnapshots(): Promise<void> {
    isLoadingSnapshots = true;
    try {
      snapshots = await gatewayConfigService.listConfigSnapshots(50);
    } catch {
      // Non-fatal in non-Tauri or recovery states
    } finally {
      isLoadingSnapshots = false;
    }
  }

  async function promptRollbackToSnapshot(snapshotId: string): Promise<void> {
    try {
      await routeService.loadRoutes();
      rollbackTargetSnapshot = await gatewayConfigService.getConfigSnapshot(snapshotId);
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
      const outcome = await gatewayConfigService.rollbackToSnapshot(
        snapshotId,
        isUndo ? false : createCheckpoint,
        isUndo ? false : restoreFirewallRules
      );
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

  onMount(() => {
    void loadSnapshots();
    void loadSavedConfigs();
    void routeService.loadRoutes();
  });

  async function inspectActiveConfig(): Promise<void> {
    isInspecting = true;
    try {
      activeInspection = await gatewayConfigService.inspectConfig(null);
      showInspectModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configValidationFailed'), formatAppError(err));
    } finally {
      isInspecting = false;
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

        <Button
          variant="outline"
          size="sm"
          onclick={() => {
            showImportModal = true;
          }}
        >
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

    <GatewaySavedConfigsSection
      {savedConfigs}
      {isLoadingSaved}
      {isRollingBack}
      bind:isApplyingSaved
      onReloadSavedConfigs={loadSavedConfigs}
      onSavedApplied={async (previousSnapshotId) => {
        undoBanner = previousSnapshotId ? { previousSnapshotId } : null;
        await routeService.loadRoutes();
        await Promise.all([loadSnapshots(), loadSavedConfigs()]);
        await onConfigChanged?.();
      }}
    />

    <GatewayHistorySection
      {snapshots}
      {isLoadingSnapshots}
      {isRollingBack}
      {isApplyingSaved}
      onReloadSnapshots={loadSnapshots}
      onRequestRollback={promptRollbackToSnapshot}
      onInspectRollback={(snap) => {
        rollbackTargetSnapshot = snap;
        showRollbackConfirmModal = true;
      }}
    />
  </div>
</Card>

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

<GatewayImportConfigModal
  bind:open={showImportModal}
  onImportApplied={async () => {
    undoBanner = null;
    await routeService.loadRoutes();
    await Promise.all([loadSnapshots(), loadSavedConfigs()]);
    await onConfigChanged?.();
  }}
/>
