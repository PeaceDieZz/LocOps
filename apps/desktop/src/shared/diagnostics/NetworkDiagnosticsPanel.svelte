<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import {
    diagnosticsService,
    formatDiagnosticDetailKey,
    formatDiagnosticDetailValue,
    formatDiagnosticStageSummary,
  } from './diagnosticsService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { navigationStore } from '../layout/navigation.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { isTauriEnvironment } from '../layout/window';
  import type {
    DiagnosticStageKind,
    DiagnosticStatus,
    RootCauseCode,
  } from '../../types/diagnostics';
  import type { BadgeVariant, IconName, SelectOption } from '../../types/tokens';
  import {
    Badge,
    Button,
    CodeHighlight,
    Collapsible,
    CopyButton,
    EmptyState,
    Icon,
    Input,
    Modal,
    Select,
    Skeleton,
    Switch,
    cn,
  } from '../ui';

  const CUSTOM_TARGET_VALUE = '__custom__';

  let selectedTarget = $state<string>(CUSTOM_TARGET_VALUE);
  let customDomain = $state('');
  let isPreviewModalOpen = $state(false);

  const routes = $derived(routeService.routes);

  const selectItems = $derived<SelectOption[]>([
    ...routes.map((route) => ({
      value: route.id,
      label: `${route.domain} → ${route.target.host}:${route.target.port}`,
    })),
    {
      value: CUSTOM_TARGET_VALUE,
      label: t('diagnostics.customDomainOption'),
    },
  ]);

  const isCustomMode = $derived(selectedTarget === CUSTOM_TARGET_VALUE || routes.length === 0);

  const canRun = $derived.by(() => {
    if (diagnosticsService.isRunning) return false;
    if (isCustomMode) {
      return customDomain.trim().length > 0;
    }
    return routes.some((r) => r.id === selectedTarget);
  });

  const activeReport = $derived(diagnosticsService.activeReport);

  function badgeVariantForStatus(status: DiagnosticStatus): BadgeVariant {
    switch (status) {
      case 'healthy':
        return 'success';
      case 'warning':
        return 'warning';
      case 'error':
        return 'danger';
      case 'skipped':
        return 'neutral';
    }
  }

  function iconForStage(stage: DiagnosticStageKind): IconName {
    switch (stage) {
      case 'dns':
        return 'globe';
      case 'gateway':
        return 'shield';
      case 'firewall':
        return 'flame';
      case 'tcp_gateway':
        return 'network';
      case 'tls':
        return 'lock';
      case 'http':
        return 'activity';
      case 'backend':
        return 'server';
    }
  }

  function quickActionForRootCause(
    code: RootCauseCode
  ): { label: string; action: () => void } | null {
    switch (code) {
      case 'gateway_not_running':
      case 'gateway_listener_down':
      case 'tls_untrusted_local_ca':
      case 'tls_cert_expired':
      case 'tls_hostname_mismatch':
      case 'tls_handshake_failed':
        return {
          label: t('diagnostics.quickAction.gateway'),
          action: () => navigationStore.setView('gateway'),
        };
      case 'firewall_blocking_gateway':
        return {
          label: t('diagnostics.quickAction.ports'),
          action: () => navigationStore.setView('ports'),
        };
      case 'route_inactive':
      case 'backend_unreachable':
      case 'dns_missing_hosts_entry':
      case 'dns_unresolved':
      case 'dns_external_mismatch':
      case 'http_upstream_error':
        return {
          label: t('diagnostics.quickAction.routes'),
          action: () => {
            if (activeReport?.route_id) {
              navigationStore.navigateToRoute(activeReport.route_id);
            } else {
              navigationStore.setView('routes');
            }
          },
        };
      default:
        return null;
    }
  }

  async function runCheck(): Promise<void> {
    if (!canRun) return;
    try {
      const request = isCustomMode ? { domain: customDomain.trim() } : { routeId: selectedTarget };
      await diagnosticsService.runNetworkDiagnostics(request);
    } catch (err: unknown) {
      notificationService.error(t('diagnostics.toast.failedTitle'), formatAppError(err));
    }
  }

  async function openBundlePreview(): Promise<void> {
    if (!activeReport) return;
    try {
      await diagnosticsService.buildRedactedPreview(activeReport, diagnosticsService.includeLogs);
      isPreviewModalOpen = true;
    } catch (err: unknown) {
      notificationService.error(t('diagnostics.toast.failedTitle'), formatAppError(err));
    }
  }

  async function exportRedactedBundle(): Promise<void> {
    if (!activeReport) return;
    try {
      const outcome = await diagnosticsService.exportBundleFile(
        activeReport,
        diagnosticsService.includeLogs
      );
      if (outcome) {
        notificationService.success(
          t('diagnostics.toast.exportedTitle'),
          t('diagnostics.toast.exportedDesc', {
            path: outcome.savedPath,
            count: outcome.redactionsCount,
          })
        );
      }
    } catch (err: unknown) {
      notificationService.error(t('diagnostics.toast.failedTitle'), formatAppError(err));
    }
  }

  onMount(() => {
    if (isTauriEnvironment()) {
      void routeService.loadRoutes().catch(() => {});
    }
  });

  $effect(() => {
    const pending = navigationStore.pendingDiagnosticTarget;
    const availableRoutes = routes;
    if (!pending) return;

    untrack(() => {
      const target = navigationStore.consumePendingDiagnosticTarget();
      if (!target) return;
      const byId = target.routeId
        ? availableRoutes.find((r) => r.id === target.routeId)
        : undefined;
      const byDomain = target.domain
        ? availableRoutes.find((r) => r.domain.toLowerCase() === target.domain?.toLowerCase())
        : undefined;
      const matched = byId ?? byDomain;
      if (matched) {
        selectedTarget = matched.id;
        customDomain = '';
      } else if (target.domain) {
        selectedTarget = CUSTOM_TARGET_VALUE;
        customDomain = target.domain;
      }
      if (isTauriEnvironment()) {
        void diagnosticsService
          .runNetworkDiagnostics(matched ? { routeId: matched.id } : { domain: target.domain })
          .catch((err: unknown) => {
            notificationService.error(t('diagnostics.toast.failedTitle'), formatAppError(err));
          });
      }
    });
  });

  $effect(() => {
    const current = activeReport;
    if (
      selectedTarget === CUSTOM_TARGET_VALUE &&
      !customDomain &&
      !navigationStore.pendingDiagnosticTarget
    ) {
      if (current) {
        if (current.route_id && routes.some((r) => r.id === current.route_id)) {
          selectedTarget = current.route_id;
        } else {
          customDomain = current.domain;
        }
      } else if (routes.length > 0) {
        selectedTarget = routes[0]!.id;
      }
    }
  });
</script>

<section class="flex flex-col gap-4" data-testid="network-diagnostics-panel">
  <div class="flex flex-col gap-1">
    <h3 class="m-0 text-sm font-semibold text-foreground">{t('diagnostics.sectionTitle')}</h3>
    <p class="m-0 text-xs text-secondary-fg">{t('diagnostics.sectionDesc')}</p>
  </div>

  <!-- Target Selector & Run Controls -->
  <div
    class="flex flex-col gap-3 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-4"
  >
    <div class="flex flex-col gap-2 sm:flex-row sm:items-center">
      <div class="min-w-0 flex-1">
        <Select
          bind:value={selectedTarget}
          items={selectItems}
          ariaLabel={t('diagnostics.targetSelectLabel')}
          size="sm"
          testId="diagnostics-target-select"
        />
      </div>

      {#if isCustomMode}
        <form
          class="min-w-0 flex-1"
          onsubmit={(e: SubmitEvent) => {
            e.preventDefault();
            if (canRun) void runCheck();
          }}
        >
          <Input
            bind:value={customDomain}
            class="h-[var(--density-control-height-sm)] text-xs"
            placeholder={t('diagnostics.customDomainPlaceholder')}
            testId="diagnostics-custom-domain-input"
          />
        </form>
      {/if}

      <Button
        variant="primary"
        size="sm"
        disabled={!canRun}
        loading={diagnosticsService.isRunning}
        onclick={runCheck}
        testId="diagnostics-run-btn"
      >
        <Icon name="activity" size={14} />
        <span>
          {diagnosticsService.isRunning
            ? t('diagnostics.runningBtn')
            : activeReport
              ? t('diagnostics.recheckBtn')
              : t('diagnostics.runBtn')}
        </span>
      </Button>
    </div>

    {#if diagnosticsService.error}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={15} class="shrink-0" />
        <span>{diagnosticsService.error}</span>
      </div>
    {/if}
  </div>

  {#if !activeReport && !diagnosticsService.isRunning}
    <EmptyState
      title={t('diagnostics.emptyTitle')}
      description={t('diagnostics.emptyDesc')}
      testId="diagnostics-empty"
    >
      {#snippet icon()}
        <Icon name="network" size={22} />
      {/snippet}
    </EmptyState>
  {:else if diagnosticsService.isRunning && !activeReport}
    <div class="flex flex-col gap-3" aria-busy="true" data-testid="diagnostics-skeleton">
      <!-- Skeleton Verdict Card -->
      <div
        class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle border-l-[3px] border-l-accent/40 bg-surface p-4"
      >
        <div class="flex items-center gap-2">
          <Skeleton width="84px" height="20px" rounded="999px" />
          <Skeleton width="140px" height="20px" rounded="var(--radius-xs)" />
          <span class="text-[11px] font-medium text-muted-fg">
            {t('diagnostics.runningProgress')}
          </span>
        </div>
        <Skeleton width="42%" height="18px" />
        <Skeleton width="72%" height="14px" />
      </div>

      <!-- Skeleton 7-Stage Pipeline Rows -->
      <div class="flex flex-col gap-2">
        {#each [1, 2, 3, 4, 5, 6, 7] as idx (idx)}
          <div
            class="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-4 py-3"
          >
            <div class="flex items-center gap-2.5">
              <Skeleton width="15px" height="15px" rounded="var(--radius-xs)" />
              <Skeleton width={idx % 2 === 0 ? '180px' : '150px'} height="16px" />
              <Skeleton width="72px" height="20px" rounded="999px" />
            </div>
            <Skeleton width="44px" height="14px" />
          </div>
        {/each}
      </div>
    </div>
  {:else if activeReport}
    {@const quickAction = quickActionForRootCause(activeReport.root_cause_code)}
    {@const isGeneralWarning =
      activeReport.overall_status === 'warning' && activeReport.root_cause_code === 'all_healthy'}
    <!-- Verdict Banner -->
    <div
      data-testid="diagnostics-verdict-card"
      class={cn(
        'flex flex-col gap-3 rounded-[var(--radius-md)] border border-l-[3px] p-4 transition-opacity',
        diagnosticsService.isRunning && 'pointer-events-none opacity-60',
        activeReport.overall_status === 'healthy' &&
          'border-success-border border-l-success-fg bg-success-bg/60',
        activeReport.overall_status === 'warning' &&
          'border-warning-border border-l-warning-fg bg-warning-bg/60',
        activeReport.overall_status === 'error' &&
          'border-danger-border border-l-danger-fg bg-danger-bg/60'
      )}
    >
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="flex min-w-0 flex-1 flex-col gap-1">
          <div class="flex flex-wrap items-center gap-2">
            <Badge variant={badgeVariantForStatus(activeReport.overall_status)} size="sm" dot pill>
              {t(`diagnostics.status.${activeReport.overall_status}`)}
            </Badge>
            <code
              class="rounded-[var(--radius-xs)] border border-border-subtle bg-background/80 px-2 py-0.5 font-mono text-xs text-foreground"
            >
              {activeReport.domain}
            </code>
            <span class="font-mono text-[11px] text-muted-fg">
              {t('diagnostics.elapsedLabel')}: {activeReport.total_duration_ms}
              {t('common.ms')}
            </span>
          </div>
          <h4 class="m-0 text-sm font-semibold text-foreground">
            {isGeneralWarning
              ? t('diagnostics.rootCause.warning_general.title')
              : t(`diagnostics.rootCause.${activeReport.root_cause_code}.title`)}
          </h4>
          <p class="m-0 text-xs text-secondary-fg">
            {isGeneralWarning
              ? t('diagnostics.rootCause.warning_general.desc', { domain: activeReport.domain })
              : t(`diagnostics.rootCause.${activeReport.root_cause_code}.desc`, {
                  domain: activeReport.domain,
                })}
          </p>
        </div>

        {#if quickAction}
          <Button variant="secondary" size="sm" onclick={quickAction.action}>
            <span>{quickAction.label}</span>
            <Icon name="chevron-right" size={13} />
          </Button>
        {/if}
      </div>
    </div>

    <!-- 7-Stage Pipeline -->
    <div class="flex flex-col gap-2" data-testid="diagnostics-stages-list">
      <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
        {t('diagnostics.pipelineTitle')}
      </h4>
      <div class="flex flex-col gap-2">
        {#each activeReport.stages as stage (stage.stage)}
          {@const detailEntries = Object.entries(stage.details)}
          <Collapsible
            open={Boolean(diagnosticsService.openStageMap[stage.stage])}
            onOpenChange={(next) => diagnosticsService.setStageOpen(stage.stage, next)}
            title={t(`diagnostics.stage.${stage.stage}`)}
            subtitle={stage.latency_ms !== null && stage.latency_ms !== undefined
              ? `${stage.latency_ms} ${t('common.ms')}`
              : undefined}
            testId={`diagnostics-stage-${stage.stage}`}
          >
            {#snippet badge()}
              <div class="flex items-center gap-2">
                <Icon name={iconForStage(stage.stage)} size={14} class="text-muted-fg" />
                <Badge variant={badgeVariantForStatus(stage.status)} size="sm" dot>
                  {t(`diagnostics.status.${stage.status}`)}
                </Badge>
              </div>
            {/snippet}

            <div class="flex flex-col gap-2.5 text-xs">
              <p class="m-0 text-foreground">
                {formatDiagnosticStageSummary(stage, activeReport)}
              </p>

              {#if detailEntries.length > 0}
                <div class="flex flex-col gap-1">
                  <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
                    {t('diagnostics.detailsTitle')}
                  </span>
                  <div
                    class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-sm)] border border-border-subtle bg-background"
                  >
                    {#each detailEntries as [k, v] (k)}
                      <div class="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5">
                        <span class="font-mono text-[11px] text-muted-fg">
                          {formatDiagnosticDetailKey(k)}
                        </span>
                        <code class="font-mono text-[11px] break-all text-foreground">
                          {formatDiagnosticDetailValue(k, v, stage)}
                        </code>
                      </div>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if stage.remediation_codes.length > 0}
                <div
                  class="flex flex-col gap-1 rounded-[var(--radius-sm)] border border-dashed border-border bg-background/70 p-2.5"
                >
                  <span class="text-[11px] font-semibold text-foreground">
                    {t('diagnostics.remediationTitle')}
                  </span>
                  {#each stage.remediation_codes as hintCode (hintCode)}
                    <p class="m-0 text-xs text-secondary-fg">
                      • {t(`diagnostics.hint.${hintCode}`)}
                    </p>
                  {/each}
                </div>
              {/if}
            </div>
          </Collapsible>
        {/each}
      </div>
    </div>

    <!-- Redacted Export Bar -->
    <div
      class="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-4 py-3"
    >
      <div class="flex items-center gap-3">
        <Switch
          size="sm"
          bind:checked={diagnosticsService.includeLogs}
          ariaLabel={t('diagnostics.includeLogsLabel')}
          testId="diagnostics-include-logs-switch"
        />
        <div class="flex flex-col">
          <span class="text-xs font-medium text-foreground">
            {t('diagnostics.includeLogsLabel')}
          </span>
          <span class="text-[11px] text-muted-fg">{t('diagnostics.includeLogsHint')}</span>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          loading={diagnosticsService.isPreviewLoading}
          onclick={openBundlePreview}
          testId="diagnostics-preview-bundle-btn"
        >
          <Icon name="eye" size={14} />
          <span>{t('diagnostics.previewBundleBtn')}</span>
        </Button>

        <Button
          variant="secondary"
          size="sm"
          loading={diagnosticsService.isExporting}
          onclick={exportRedactedBundle}
          testId="diagnostics-export-bundle-btn"
        >
          <Icon name="download" size={14} />
          <span>{t('diagnostics.exportBundleBtn')}</span>
        </Button>
      </div>
    </div>
  {/if}
</section>

<Modal
  open={isPreviewModalOpen}
  size="lg"
  testId="diagnostics-bundle-preview-modal"
  onclose={() => (isPreviewModalOpen = false)}
>
  {#snippet header()}
    <div class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
      <h2 class="m-0 text-base font-semibold text-foreground">
        {t('diagnostics.previewModalTitle')}
      </h2>
      {#if diagnosticsService.bundlePreview}
        <Badge variant="success" size="sm" pill>
          {t('diagnostics.redactionsAppliedBadge', {
            count: diagnosticsService.bundlePreview.redactionsCount,
          })}
        </Badge>
        <span class="font-mono text-xs text-muted-fg">
          {t('diagnostics.bundleSizeLabel')}: {(
            diagnosticsService.bundlePreview.byteSize / 1024
          ).toFixed(1)} KB
        </span>
      {/if}
    </div>
    <button
      type="button"
      class="inline-flex size-7 shrink-0 items-center justify-center rounded-[var(--radius-sm)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      onclick={() => (isPreviewModalOpen = false)}
      aria-label={t('common.close')}
    >
      <Icon name="x" size={14} />
    </button>
  {/snippet}

  {#if diagnosticsService.bundlePreview}
    <div
      class="max-h-[420px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
    >
      <CodeHighlight code={diagnosticsService.bundlePreview.jsonContent} language="json" />
    </div>
  {/if}

  {#snippet footer()}
    <div class="flex w-full items-center justify-between gap-2">
      <div>
        {#if diagnosticsService.bundlePreview}
          <CopyButton
            text={diagnosticsService.bundlePreview.jsonContent}
            title={t('diagnostics.copyJson')}
          />
        {/if}
      </div>
      <div class="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          loading={diagnosticsService.isExporting}
          onclick={exportRedactedBundle}
        >
          <Icon name="download" size={14} />
          <span>{t('diagnostics.exportBundleBtn')}</span>
        </Button>
        <Button variant="primary" size="sm" onclick={() => (isPreviewModalOpen = false)}>
          <span>{t('common.close')}</span>
        </Button>
      </div>
    </div>
  {/snippet}
</Modal>
