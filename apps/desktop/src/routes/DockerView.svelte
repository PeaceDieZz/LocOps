<script lang="ts">
  import { onMount } from 'svelte';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import {
    dockerService,
    filterDockerContainers,
    findMatchingRouteForBinding,
    buildFallbackPublishSnippets,
    getDockerPortIneligibilityCode,
    isBindingQuickRouteEligible,
    resolveProbeHostPort,
    safeDockerMetadataEntries as safeMetadataEntries,
  } from '../shared/docker/dockerService.svelte';
  import { routeService } from '../shared/routes/routeService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import RouteModal from '../shared/routes/RouteModal.svelte';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { isTauriEnvironment } from '../shared/layout/window';
  import type {
    DockerContainerSummary,
    DockerPortBinding,
    DockerQuickRouteReasonCode,
  } from '../types/docker';
  import type { RouteDraft } from '../types/route';
  import {
    Badge,
    Button,
    CopyButton,
    EmptyState,
    Icon,
    Modal,
    SearchInput,
    Skeleton,
    Tooltip,
  } from '../shared/ui';

  let searchQuery = $state('');
  let isQuickRouteModalOpen = $state(false);
  let quickRouteDraft = $state<RouteDraft | null>(null);
  let explanationModalData = $state<{
    containerName: string;
    binding: DockerPortBinding;
    reasonCode: DockerQuickRouteReasonCode;
    cliExample: string | null;
    composeExample: string | null;
  } | null>(null);

  const report = $derived(dockerService.report);
  const containers = $derived(report?.containers ?? []);
  const filteredContainers = $derived(filterDockerContainers(containers, searchQuery));

  async function refreshDiscovery(): Promise<void> {
    try {
      await dockerService.discover();
    } catch (err: unknown) {
      notificationService.error(t('docker.toast.loadFailed'), formatAppError(err));
    }
  }

  async function probeBinding(binding: DockerPortBinding): Promise<void> {
    const target = resolveProbeHostPort(binding);
    if (!target) return;
    try {
      await dockerService.probePublishedPort(target.host, target.port);
    } catch (err: unknown) {
      notificationService.error(t('docker.toast.probeFailed'), formatAppError(err));
    }
  }

  function openIneligibilityModal(
    container: DockerContainerSummary,
    binding: DockerPortBinding,
    reasonCode?: DockerQuickRouteReasonCode,
    cliExample?: string | null,
    composeExample?: string | null
  ): void {
    const fallbackCode = getDockerPortIneligibilityCode(binding);
    const resolvedReason: DockerQuickRouteReasonCode =
      reasonCode ??
      (fallbackCode === 'non_tcp'
        ? 'ineligible_non_tcp'
        : fallbackCode === 'unpublished'
          ? 'ineligible_unpublished'
          : 'ineligible_invalid_target');
    const snippets =
      resolvedReason === 'ineligible_unpublished'
        ? buildFallbackPublishSnippets(binding.container_port)
        : null;
    explanationModalData = {
      containerName: container.name,
      binding,
      reasonCode: resolvedReason,
      cliExample: cliExample ?? snippets?.cli ?? null,
      composeExample: composeExample ?? snippets?.compose ?? null,
    };
  }

  async function handleQuickRoute(
    container: DockerContainerSummary,
    binding: DockerPortBinding
  ): Promise<void> {
    try {
      const suggestion = await dockerService.suggestQuickRoute({
        containerName: container.name,
        composeService: container.compose_service ?? null,
        shortId: container.short_id,
        binding,
        probeReachability: true,
      });

      if (
        !suggestion.eligible ||
        !suggestion.suggested_domain ||
        !suggestion.suggested_host ||
        !suggestion.suggested_port
      ) {
        openIneligibilityModal(
          container,
          binding,
          suggestion.reason_code,
          suggestion.publish_example_cli,
          suggestion.publish_example_compose
        );
        return;
      }

      const bindingStr = binding.host_port
        ? `${binding.host_ip ?? '0.0.0.0'}:${binding.host_port} -> ${binding.container_port}/${binding.protocol}`
        : `${binding.container_port}/${binding.protocol}`;

      quickRouteDraft = {
        domain: suggestion.suggested_domain,
        targetHost: suggestion.suggested_host,
        targetPort: suggestion.suggested_port,
        tlsMode: suggestion.suggested_tls_mode,
        preferredProjectName: container.compose_project ?? null,
        sourceLabel: t('docker.quickRoute.sourceBanner', {
          container: container.name,
          binding: bindingStr,
        }),
        cautionNotice:
          suggestion.caution_code === 'local_host_lan_binding'
            ? t('docker.quickRoute.localHostLanNote', {
                ip: binding.host_ip ?? suggestion.suggested_host,
              })
            : suggestion.caution_code === 'specific_interface_binding'
              ? t('docker.quickRoute.specificInterfaceCaution', {
                  ip: binding.host_ip ?? suggestion.suggested_host,
                })
              : null,
        cautionVariant: suggestion.caution_code === 'local_host_lan_binding' ? 'info' : 'warning',
        initialProbe: suggestion.probe_result ?? null,
      };
      isQuickRouteModalOpen = true;
    } catch (err: unknown) {
      notificationService.error(t('docker.quickRoute.suggestFailed'), formatAppError(err));
    }
  }

  onMount(() => {
    if (isTauriEnvironment()) {
      if (!dockerService.report && !dockerService.isLoading) {
        void refreshDiscovery();
      }
      if (routeService.routes.length === 0) {
        routeService.loadRoutes().catch(() => {});
      }
    }
  });
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-docker"
  aria-labelledby="tab-docker"
>
  <div class="mx-auto flex max-w-[1160px] flex-col gap-5 pb-10">
    <!-- Header -->
    <header
      class="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-4"
    >
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2.5">
          <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">
            {t('docker.title')}
          </h1>
          <Badge variant="info" size="sm" pill>{t('docker.readOnlyBadge')}</Badge>
          {#if report?.availability === 'available'}
            <Badge variant="neutral" size="sm" pill>
              {t('docker.count', { count: containers.length })}
            </Badge>
          {/if}
          {#if report?.engine_version}
            <code
              class="rounded-[var(--radius-xs)] border border-border-subtle bg-surface px-2 py-0.5 font-mono text-[11px] text-muted-fg"
            >
              Engine v{report.engine_version}
            </code>
          {/if}
        </div>
        <p class="m-0 text-sm text-secondary-fg">{t('docker.description')}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        {#if report?.availability === 'available' && containers.length > 0}
          <SearchInput
            bind:value={searchQuery}
            size="sm"
            placeholder={t('docker.searchPlaceholder')}
          />
        {/if}
        <Button
          variant="soft"
          size="sm"
          loading={dockerService.isLoading}
          onclick={refreshDiscovery}
          testId="docker-refresh-btn"
        >
          <Icon name="refresh-cw" size={13} />
          <span>
            {dockerService.isLoading ? t('docker.refreshingBtn') : t('docker.refreshBtn')}
          </span>
        </Button>
      </div>
    </header>

    {#if report?.security_notice_code === 'linux_docker_group_privilege'}
      <div
        class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg/70 px-4 py-2.5 text-xs text-warning-fg"
      >
        <Icon name="shield" size={15} class="mt-0.5 shrink-0" />
        <span>{t('docker.securityNotice.linuxGroup')}</span>
      </div>
    {/if}

    {#if dockerService.error}
      <div
        role="alert"
        class="rounded-[var(--radius-md)] border border-danger-border bg-danger-bg px-4 py-2.5 text-[13px] text-danger-fg"
      >
        {dockerService.error}
      </div>
    {/if}

    {#if dockerService.isLoading && !report}
      <div class="flex flex-col gap-3" aria-busy="true" data-testid="docker-skeleton">
        {#each [1, 2] as cardIdx (cardIdx)}
          <div
            class="flex flex-col gap-3 rounded-[var(--radius-lg)] border border-border bg-surface p-4"
          >
            <div class="flex flex-col gap-2">
              <div class="flex items-center gap-2">
                <Skeleton width="16px" height="16px" rounded="var(--radius-xs)" />
                <Skeleton width={cardIdx === 1 ? '168px' : '140px'} height="18px" />
                <Skeleton width="76px" height="20px" rounded="999px" />
              </div>
              <div class="flex items-center gap-2">
                <Skeleton width="150px" height="14px" />
                <Skeleton width="90px" height="14px" />
              </div>
            </div>
            <div class="flex flex-col gap-1.5 border-t border-border-subtle pt-3">
              <Skeleton width="110px" height="12px" />
              {#each [1, 2] as portIdx (portIdx)}
                <div
                  class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
                >
                  <div class="flex items-center gap-2">
                    <Skeleton width="108px" height="20px" rounded="var(--radius-sm)" />
                    <Skeleton width="140px" height="14px" />
                  </div>
                  <div class="flex items-center gap-2">
                    <Skeleton width="96px" height="26px" rounded="var(--radius-sm)" />
                    <Skeleton width="118px" height="26px" rounded="var(--radius-sm)" />
                  </div>
                </div>
              {/each}
            </div>
          </div>
        {/each}
      </div>
    {:else if report && report.availability !== 'available'}
      <EmptyState
        title={t(`docker.state.${report.availability}.title`)}
        description={t(`docker.state.${report.availability}.desc`)}
        testId="docker-unavailable-state"
      >
        {#snippet icon()}
          <Icon name="container" size={22} />
        {/snippet}
      </EmptyState>
    {:else if containers.length === 0}
      <EmptyState
        title={t('docker.state.available.emptyTitle')}
        description={t('docker.state.available.emptyDesc')}
        testId="docker-empty-state"
      >
        {#snippet icon()}
          <Icon name="container" size={22} />
        {/snippet}
      </EmptyState>
    {:else if filteredContainers.length === 0}
      <div
        class="flex flex-col items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-5 py-8 text-center"
      >
        <p class="m-0 text-sm font-semibold text-foreground">{t('docker.searchEmptyTitle')}</p>
        <p class="m-0 mb-2 text-[13px] text-muted-fg">
          {t('docker.searchEmptyDesc', { query: searchQuery })}
        </p>
        <Button variant="outline" size="sm" onclick={() => (searchQuery = '')}>
          {t('docker.clearSearch')}
        </Button>
      </div>
    {:else}
      <div class="flex flex-col gap-3" data-testid="docker-containers-list">
        {#each filteredContainers as container (container.id)}
          {@const extraLabels = safeMetadataEntries(container)}
          <article
            data-testid="docker-container-card"
            class="flex flex-col gap-3 rounded-[var(--radius-lg)] border border-border bg-surface p-4"
          >
            <!-- Container Header -->
            <div class="flex flex-wrap items-start justify-between gap-3">
              <div class="flex min-w-0 flex-1 flex-col gap-1">
                <div class="flex flex-wrap items-center gap-2">
                  <Icon name="container" size={16} class="shrink-0 text-accent" />
                  <span class="truncate text-[15px] font-semibold text-foreground">
                    {container.name}
                  </span>
                  <Badge variant="success" size="sm" dot pill>
                    {t('docker.container.running')}
                  </Badge>
                  {#if container.compose_project}
                    <Badge variant="neutral" size="sm">
                      {t('docker.container.composeLabel')}: {container.compose_project}{container.compose_service
                        ? ` / ${container.compose_service}`
                        : ''}
                    </Badge>
                  {/if}
                </div>

                <div class="flex flex-wrap items-center gap-2 text-xs text-secondary-fg">
                  <code class="font-mono text-foreground">{container.image}</code>
                  <span class="text-muted-fg">·</span>
                  <code class="font-mono text-[11px] text-muted-fg">{container.short_id}</code>
                  <CopyButton text={container.short_id} title={t('docker.container.copyId')} />
                  {#if container.status}
                    <span class="text-muted-fg">·</span>
                    <span class="text-[11px] text-muted-fg">{container.status}</span>
                  {/if}
                </div>

                {#if extraLabels.length > 0}
                  <div class="flex flex-wrap gap-1.5 pt-0.5">
                    {#each extraLabels as [k, v] (k)}
                      <span
                        class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-fg"
                      >
                        {k}={v}
                      </span>
                    {/each}
                  </div>
                {/if}
              </div>
            </div>

            <!-- Ports Grid -->
            <div class="flex flex-col gap-1.5 border-t border-border-subtle pt-3">
              <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
                {t('docker.container.portsTitle')}
              </span>

              {#if container.ports.length === 0}
                <p class="m-0 text-xs text-muted-fg">{t('docker.container.noPorts')}</p>
              {:else}
                <div class="flex flex-col gap-1.5">
                  {#each container.ports as binding (`${binding.host_ip ?? 'none'}:${binding.host_port ?? 0}->${binding.container_port}/${binding.protocol}`)}
                    {@const probeTarget = resolveProbeHostPort(binding)}
                    {@const probeKey = probeTarget
                      ? `${probeTarget.host}:${probeTarget.port}`
                      : null}
                    {@const probeResult = probeKey ? dockerService.portProbes[probeKey] : undefined}
                    {@const isProbingThis = Boolean(
                      probeKey && dockerService.probingKey === probeKey
                    )}
                    {@const matchedRoute = findMatchingRouteForBinding(
                      binding,
                      routeService.routes
                    )}
                    {@const canQuickRoute = isBindingQuickRouteEligible(binding)}
                    {@const suggestKey = `${container.short_id}:${binding.host_port ?? 0}->${binding.container_port}/${binding.protocol}`}
                    {@const isSuggestingThis = dockerService.suggestingKey === suggestKey}
                    <div
                      class="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
                    >
                      <div class="flex flex-wrap items-center gap-2">
                        {#if binding.host_port && binding.reachability === 'loopback_reachable'}
                          <Badge variant="success" size="sm" dot>
                            {t('docker.port.loopbackLabel')}
                          </Badge>
                        {:else if binding.host_port && binding.reachability === 'all_interfaces_reachable'}
                          <Badge variant="success" size="sm" dot>
                            {t('docker.port.allInterfacesLabel')}
                          </Badge>
                        {:else if binding.host_port && binding.reachability === 'specific_host_interface'}
                          {#if binding.is_local_host_ip}
                            <Tooltip
                              text={t('docker.port.localHostLanTooltip', {
                                ip: binding.host_ip ?? '',
                              })}
                            >
                              <Badge variant="info" size="sm" dot>
                                {t('docker.port.localHostLanLabel', {
                                  ip: binding.host_ip ?? '',
                                })}
                              </Badge>
                            </Tooltip>
                          {:else}
                            <Tooltip
                              text={t('docker.port.specificInterfaceTooltip', {
                                ip: binding.host_ip ?? '',
                              })}
                            >
                              <Badge variant="warning" size="sm" dot>
                                {t('docker.port.specificInterfaceLabel', {
                                  ip: binding.host_ip ?? '',
                                })}
                              </Badge>
                            </Tooltip>
                          {/if}
                        {:else}
                          <Tooltip text={t('docker.port.unpublishedTooltip')}>
                            <Badge variant="neutral" size="sm">
                              {t('docker.port.unpublishedLabel')}
                            </Badge>
                          </Tooltip>
                        {/if}

                        <code class="font-mono text-foreground">
                          {#if binding.host_port}
                            {binding.host_ip ?? '0.0.0.0'}:{binding.host_port} →
                          {/if}
                          {binding.container_port}/{binding.protocol}
                        </code>

                        {#if binding.suggested_host_target}
                          <span class="text-muted-fg">|</span>
                          <span class="text-[11px] text-muted-fg">
                            {t('docker.port.targetLabel')}:
                          </span>
                          <code class="font-mono text-accent">
                            {binding.suggested_host_target}
                          </code>
                          <CopyButton
                            text={binding.suggested_host_target}
                            title={t('docker.port.copyTarget')}
                          />
                        {/if}
                      </div>

                      <div class="flex flex-wrap items-center gap-2">
                        {#if probeTarget}
                          {#if probeResult}
                            {#if probeResult.is_reachable}
                              <Badge variant="success" size="sm" dot>
                                {t('docker.port.reachable', {
                                  latency: probeResult.latency_ms ?? 1,
                                })}
                              </Badge>
                            {:else}
                              <Badge variant="danger" size="sm" dot>
                                {t('docker.port.unreachable')}
                              </Badge>
                            {/if}
                          {/if}

                          <Button
                            variant="outline"
                            size="sm"
                            loading={isProbingThis}
                            onclick={() => probeBinding(binding)}
                            testId="docker-probe-port-btn"
                          >
                            <Icon name="activity" size={12} />
                            <span>{t('docker.port.probeBtn')}</span>
                          </Button>
                        {/if}

                        {#if matchedRoute}
                          <Button
                            variant="secondary"
                            size="sm"
                            onclick={() => navigationStore.navigateToRoute(matchedRoute.id)}
                            testId="docker-open-route-btn"
                          >
                            <Icon name="external-link" size={12} />
                            <span>{t('docker.quickRoute.openRouteBtn')}</span>
                            <code class="font-mono text-[11px] text-accent">
                              {matchedRoute.domain}
                            </code>
                          </Button>
                        {:else if canQuickRoute}
                          <Button
                            variant="soft"
                            size="sm"
                            loading={isSuggestingThis}
                            onclick={() => handleQuickRoute(container, binding)}
                            testId="docker-create-route-btn"
                          >
                            <Icon name="plus" size={12} />
                            <span>{t('docker.quickRoute.createBtn')}</span>
                          </Button>
                        {:else}
                          <Button
                            variant="ghost"
                            size="sm"
                            onclick={() => openIneligibilityModal(container, binding)}
                            testId="docker-why-unavailable-btn"
                          >
                            <Icon name="info" size={12} />
                            <span>{t('docker.quickRoute.whyUnavailableBtn')}</span>
                          </Button>
                        {/if}
                      </div>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          </article>
        {/each}
      </div>
    {/if}
  </div>

  <RouteModal
    bind:open={isQuickRouteModalOpen}
    initialDraft={quickRouteDraft}
    onsaved={() => {
      isQuickRouteModalOpen = false;
      quickRouteDraft = null;
    }}
    onclose={() => {
      quickRouteDraft = null;
    }}
  />

  {#if explanationModalData}
    {@const composeYamlSnippet = `ports:\n  - "${explanationModalData.composeExample ?? ''}"`}
    <Modal
      open={true}
      title={t('docker.quickRoute.explainTitle')}
      description={`${explanationModalData.containerName} · ${explanationModalData.binding.container_port}/${explanationModalData.binding.protocol.toUpperCase()}`}
      onclose={() => (explanationModalData = null)}
      size="md"
      testId="docker-ineligible-modal"
    >
      <div class="flex flex-col gap-3.5 text-xs">
        <div
          class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-warning-fg"
        >
          <Icon name="alert-triangle" size={15} class="mt-0.5 shrink-0" />
          <div class="flex flex-col gap-1">
            <span class="font-semibold">
              {t(`docker.quickRoute.reason.${explanationModalData.reasonCode}.title`)}
            </span>
            <p class="m-0 leading-relaxed">
              {t(`docker.quickRoute.reason.${explanationModalData.reasonCode}.desc`, {
                containerPort: explanationModalData.binding.container_port,
                protocol: explanationModalData.binding.protocol.toUpperCase(),
              })}
            </p>
          </div>
        </div>

        {#if explanationModalData.cliExample}
          <div class="flex flex-col gap-1.5">
            <span class="font-medium text-secondary-fg">
              {t('docker.quickRoute.publishCliLabel')}
            </span>
            <div
              class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
            >
              <code class="font-mono text-xs text-foreground">
                {explanationModalData.cliExample}
              </code>
              <CopyButton
                text={explanationModalData.cliExample}
                title={t('docker.quickRoute.copySnippet')}
              />
            </div>
          </div>
        {/if}

        {#if explanationModalData.composeExample}
          <div class="flex flex-col gap-1.5">
            <span class="font-medium text-secondary-fg">
              {t('docker.quickRoute.publishComposeLabel')}
            </span>
            <div
              class="flex items-start justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
            >
              <pre
                class="m-0 font-mono text-xs leading-relaxed text-foreground">{composeYamlSnippet}</pre>
              <CopyButton text={composeYamlSnippet} title={t('docker.quickRoute.copySnippet')} />
            </div>
            <p class="m-0 text-[11px] leading-relaxed text-muted-fg">
              {t('docker.quickRoute.composeLoopbackHint')}
            </p>
          </div>
        {/if}

        <p class="m-0 text-[11px] leading-relaxed text-muted-fg">
          {t('docker.quickRoute.readOnlyNote')}
        </p>
      </div>

      {#snippet footer()}
        <Button variant="outline" size="sm" onclick={() => (explanationModalData = null)}>
          {t('common.close')}
        </Button>
      {/snippet}
    </Modal>
  {/if}
</div>
