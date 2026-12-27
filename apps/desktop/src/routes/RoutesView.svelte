<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import {
    t,
    formatAppError,
    formatProbeMessage,
    formatApplyOutcome,
  } from '../shared/i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    EmptyState,
    Icon,
    SearchInput,
    Skeleton,
    Tooltip,
    cn,
  } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { domainService } from '../shared/domains/domainService.svelte';
  import { isLocalDomain, routeService } from '../shared/routes/routeService.svelte';
  import { certificateService } from '../shared/certificates/certificateService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import { isTauriEnvironment, openExternalUrl } from '../shared/layout/window';
  import DnsDiagnosticModal from '../shared/domains/DnsDiagnosticModal.svelte';
  import RouteModal from '../shared/routes/RouteModal.svelte';
  import RoutePreviewModal from '../shared/routes/RoutePreviewModal.svelte';
  import RouteRow from '../shared/routes/RouteRow.svelte';
  import RouteDeleteModal from '../shared/routes/RouteDeleteModal.svelte';
  import type { Route } from '../types/route';
  import type { CertificateMetadata } from '../types/certificate';
  import { isEligibleForManagedHosts } from '../types/domain';

  let searchQuery = $state('');
  let isRouteModalOpen = $state(false);
  let routeToEdit = $state<Route | null>(null);
  let routeToDelete = $state<Route | null>(null);
  let hasManagedHostsOnDelete = $state(false);
  let removeManagedHostsOnDelete = $state(false);
  let isDeletingRoute = $state(false);
  let isPreviewModalOpen = $state(false);

  let selectedDiagnosticDomain = $state<string | null>(null);
  let selectedDiagnosticTarget = $state<{ host: string; port: number } | null>(null);
  let isDiagnosticOpen = $state(false);

  let isSyncingGateway = $state(false);
  let probingIds = $state<Record<string, boolean>>({});
  let highlightedRouteId = $state<string | null>(null);
  let highlightTimer: ReturnType<typeof setTimeout> | null = null;

  function clearRouteHighlight(): void {
    if (highlightTimer) {
      clearTimeout(highlightTimer);
      highlightTimer = null;
    }
    highlightedRouteId = null;
  }

  $effect(() => {
    const targetId = navigationStore.highlightedRouteId;
    if (!targetId) return;
    if (!routes.some((r) => r.id === targetId)) return;

    if (searchQuery.trim()) {
      searchQuery = '';
    }
    navigationStore.clearHighlightedRoute();
    clearRouteHighlight();
    highlightedRouteId = targetId;
    highlightTimer = setTimeout(() => {
      highlightedRouteId = null;
      highlightTimer = null;
    }, 3500);

    void tick().then(() => {
      if (typeof document === 'undefined') return;
      const safeId =
        typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
          ? CSS.escape(targetId)
          : targetId.replace(/"/g, '\\"');
      document
        .querySelector(`[data-route-id="${safeId}"]`)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });

  onDestroy(() => {
    clearRouteHighlight();
  });

  onMount(() => {
    void (async () => {
      await Promise.all([
        routeService.loadRoutes().catch(() => []),
        domainService.loadDomains().catch(() => []),
      ]);
      if (isTauriEnvironment() && routeService.routes.length > 0) {
        void domainService.refreshRouteDiagnostics(routeService.routes);
      }
    })();
    certificateService.loadCertificates().catch(() => {});
  });

  const routes = $derived(routeService.routes);

  const activeRoutesCount = $derived(routes.filter((r) => r.status === 'Active').length);

  const filteredRoutes = $derived(
    routes.filter((r) => {
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      const upstreamStr = `${r.target.host}:${r.target.port}`;
      return r.domain.toLowerCase().includes(q) || upstreamStr.toLowerCase().includes(q);
    })
  );

  function findCertificateForRoute(route: Route): CertificateMetadata | null {
    const matches = certificateService.certificates.filter(
      (cert) =>
        cert.in_use_by_routes.includes(route.domain) || cert.in_use_by_routes.includes(route.id)
    );
    if (matches.length === 0) return null;
    if (route.tls_mode === 'CustomCert') {
      return matches.find((cert) => cert.source === 'custom_imported') ?? matches[0] ?? null;
    }
    return matches[0] ?? null;
  }

  function getProtocolHint(route: Route, matchedCert: CertificateMetadata | null): string {
    switch (route.tls_mode) {
      case 'Disabled':
        return t('routes.hintHttp');
      case 'InternalCa':
        return t('routes.hintInternalCa');
      case 'CustomCert':
        return matchedCert
          ? t('routes.hintCustomCert', { cert: matchedCert.subject_cn })
          : t('routes.tlsBadgeCustomCert');
      case 'Auto':
        return isLocalDomain(route.domain) ? t('routes.hintAutoLocalCa') : t('routes.hintAuto');
    }
  }

  function openCreateRoute(): void {
    routeToEdit = null;
    isRouteModalOpen = true;
  }

  function openEditRoute(route: Route): void {
    routeToEdit = route;
    isRouteModalOpen = true;
  }

  function openDnsDiagnostic(domain: string, targetHost?: string, targetPort?: number): void {
    selectedDiagnosticDomain = domain;
    selectedDiagnosticTarget =
      targetHost && targetPort ? { host: targetHost, port: targetPort } : null;
    isDiagnosticOpen = true;
  }

  function getDnsStatusVariant(
    domain: string
  ): 'healthy' | 'warning' | 'error' | 'checking' | 'unchecked' {
    const diag = domainService.getCachedDiagnostic(domain);
    if (!diag) {
      return domainService.checkingDomains[domain.trim().toLowerCase()] ? 'checking' : 'unchecked';
    }
    if (diag.issues.some((i) => i.severity === 'error')) return 'error';
    if (diag.issues.some((i) => i.severity === 'warning')) return 'warning';
    if (
      diag.endpoint_probe &&
      (!diag.endpoint_probe.target_reachable ||
        (!diag.endpoint_probe.gateway_http_reachable &&
          !diag.endpoint_probe.gateway_https_reachable))
    ) {
      return 'warning';
    }
    return 'healthy';
  }

  async function handleRefreshAllDns(): Promise<void> {
    if (!isTauriEnvironment()) return;
    await domainService.refreshRouteDiagnostics(routeService.routes, { force: true });
  }

  async function openInBrowser(route: Route): Promise<void> {
    const protocol = route.tls_mode === 'Disabled' ? 'http' : 'https';
    const url = `${protocol}://${route.domain}`;
    try {
      await openExternalUrl(url);
    } catch {
      if (typeof window !== 'undefined') {
        window.open(url, '_blank');
      }
    }
  }

  async function handleToggle(route: Route): Promise<void> {
    const willEnable = route.status !== 'Active';
    try {
      await routeService.toggleStatus(route.id, willEnable, true);
      notificationService.success(
        t('routes.toggleSuccess'),
        `${route.domain} -> ${willEnable ? t('routes.statusLabelActive') : t('routes.statusLabelInactive')}`
      );
    } catch (e: unknown) {
      notificationService.error(t('routes.error.operationFailed'), formatAppError(e));
    }
  }

  function requestDeleteRoute(route: Route): void {
    routeToDelete = route;
    hasManagedHostsOnDelete = false;
    removeManagedHostsOnDelete = false;

    const cleanDomain = route.domain.trim().toLowerCase();
    const sharedByOtherRoute = routeService.routes.some(
      (r) => r.id !== route.id && r.domain.trim().toLowerCase() === cleanDomain
    );
    if (!sharedByOtherRoute && isTauriEnvironment() && isEligibleForManagedHosts(cleanDomain)) {
      const targetId = route.id;
      void domainService
        .inspectHostsFile(cleanDomain)
        .then((insp) => {
          if (
            routeToDelete?.id === targetId &&
            insp.matching_entries.some((entry) => entry.is_locops_managed)
          ) {
            hasManagedHostsOnDelete = true;
            removeManagedHostsOnDelete = true;
          }
        })
        .catch(() => {});
    }
  }

  function cancelDeleteRoute(): void {
    if (isDeletingRoute) return;
    routeToDelete = null;
    hasManagedHostsOnDelete = false;
    removeManagedHostsOnDelete = false;
  }

  async function confirmDeleteRoute(): Promise<void> {
    if (!routeToDelete) return;
    const targetRoute = routeToDelete;
    const shouldRemoveHosts = hasManagedHostsOnDelete && removeManagedHostsOnDelete;
    isDeletingRoute = true;
    try {
      await routeService.deleteRoute(targetRoute.id, true);
      notificationService.success(
        t('routes.deletedTitle'),
        targetRoute.domain,
        notificationService.settings.notify_project_events
      );
      if (shouldRemoveHosts) {
        try {
          const res = await domainService.removeManagedHostsEntry(targetRoute.domain);
          if (res.status.kind === 'removed') {
            notificationService.success(t('routes.toast.hostsRemoved', { domain: res.domain }));
          }
        } catch (hostsErr: unknown) {
          notificationService.warning(
            t('routes.toast.hostsActionWarning', {
              domain: targetRoute.domain,
              reason: formatAppError(hostsErr),
            })
          );
        }
      }
      routeToDelete = null;
      hasManagedHostsOnDelete = false;
      removeManagedHostsOnDelete = false;
    } catch (e: unknown) {
      notificationService.error(t('routes.error.operationFailed'), formatAppError(e));
    } finally {
      isDeletingRoute = false;
    }
  }

  async function handleProbeUpstream(route: Route): Promise<void> {
    probingIds[route.id] = true;
    try {
      const res = await routeService.probeBackend(route.target.host, route.target.port, 1200);
      if (res.is_reachable) {
        notificationService.success(
          t('routes.probeTitleSuccess'),
          `${route.target.host}:${route.target.port} (${res.latency_ms ?? 0} ${t('common.ms')})`
        );
      } else {
        notificationService.warning(t('routes.probeTitleFail'), formatProbeMessage(res));
      }
    } finally {
      probingIds[route.id] = false;
    }
  }

  async function handleSyncWithGateway(): Promise<void> {
    isSyncingGateway = true;
    try {
      const res = await routeService.applyToGateway();
      if (res.applied) {
        notificationService.success(t('routes.appliedSuccess'), formatApplyOutcome(res));
      } else {
        notificationService.error(t('routes.applyFailed'), formatApplyOutcome(res));
      }
    } catch (e: unknown) {
      notificationService.error(t('routes.applyFailed'), formatAppError(e));
    } finally {
      isSyncingGateway = false;
    }
  }
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-routes"
  aria-labelledby="tab-routes"
>
  <div class="mx-auto flex max-w-[1160px] flex-col gap-5 pb-10">
    <!-- View Header with Inline Metrics -->
    <header
      class="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-4"
    >
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2.5">
          <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">
            {t('routes.title')}
          </h1>
          <Badge variant="neutral" size="sm" pill>{routes.length}</Badge>
          <Badge variant="success" size="sm" dot pill>
            {activeRoutesCount}
            {t('routes.badgeActive')}
          </Badge>
        </div>
        <p class="m-0 text-sm text-secondary-fg">{t('routes.description')}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button variant="soft" size="sm" testId="add-route-btn" onclick={openCreateRoute}>
          <Icon name="plus" size={13} />
          <span>{t('routes.add')}</span>
        </Button>
      </div>
    </header>

    <!-- Toolbar -->
    {#if routes.length > 0}
      <div class="flex flex-wrap items-center justify-between gap-3">
        <SearchInput
          bind:value={searchQuery}
          placeholder={t('routes.searchPlaceholder')}
          class="min-w-[260px] flex-1 max-w-[440px]"
        />

        <div class="flex flex-wrap items-center gap-2">
          <Tooltip text={t('routes.refreshDnsTooltip')}>
            <Button
              variant="secondary"
              size="md"
              onclick={handleRefreshAllDns}
              disabled={domainService.isBatchRefreshing}
              ariaLabel={t('routes.refreshDnsTooltip')}
              testId="routes-refresh-dns-btn"
            >
              <Icon
                name="globe"
                size={14}
                class={cn(domainService.isBatchRefreshing && 'animate-pulse text-accent')}
              />
              <span>{t('routes.refreshDnsBtn')}</span>
            </Button>
          </Tooltip>
          <Button
            variant="secondary"
            size="md"
            onclick={() => {
              isPreviewModalOpen = true;
            }}
          >
            <Icon name="eye" size={14} />
            <span>{t('routes.preview')}</span>
          </Button>
          <Button
            variant="secondary"
            size="md"
            onclick={handleSyncWithGateway}
            disabled={isSyncingGateway}
          >
            <Icon name="refresh-cw" size={14} class={cn(isSyncingGateway && 'animate-spin')} />
            <span>{t('routes.sync')}</span>
          </Button>
        </div>
      </div>
    {/if}

    <!-- Error Banner -->
    {#if routeService.error}
      <div
        role="alert"
        class="rounded-[var(--radius-md)] border border-danger-border bg-danger-bg px-4 py-2.5 text-[13px] text-danger-fg"
      >
        {routeService.error}
      </div>
    {/if}

    <!-- Routes List -->
    {#if routeService.isLoading && routes.length === 0}
      <div class="flex flex-col gap-2.5" aria-busy="true">
        <Skeleton height="68px" rounded="var(--radius-md)" />
        <Skeleton height="68px" rounded="var(--radius-md)" />
        <Skeleton height="68px" rounded="var(--radius-md)" />
      </div>
    {:else if routes.length === 0}
      <EmptyState
        title={t('routes.emptyTitle')}
        description={t('routes.emptyDesc')}
        actionLabel={t('routes.add')}
        action={openCreateRoute}
      >
        {#snippet icon()}
          <Icon name="git-merge" size={22} />
        {/snippet}
      </EmptyState>
    {:else if filteredRoutes.length === 0}
      <div
        class="flex flex-col items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-5 py-8 text-center"
      >
        <p class="m-0 text-sm font-semibold text-foreground">{t('routes.searchEmptyTitle')}</p>
        <p class="m-0 mb-2 text-[13px] text-muted-fg">
          {t('routes.searchEmptyDesc', { query: searchQuery })}
        </p>
        <Button variant="secondary" size="sm" onclick={() => (searchQuery = '')}>
          {t('common.clearSearch')}
        </Button>
      </div>
    {:else}
      <div
        role="list"
        class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface"
      >
        {#each filteredRoutes as route (route.id)}
          {@const upstreamAddr = `${route.target.host}:${route.target.port}`}
          {@const matchedCert = findCertificateForRoute(route)}
          <RouteRow
            {route}
            cachedProbe={routeService.lastProbeResults[upstreamAddr]}
            dnsStatus={getDnsStatusVariant(route.domain)}
            protocolHint={getProtocolHint(route, matchedCert)}
            isHighlighted={highlightedRouteId === route.id}
            isProbing={Boolean(probingIds[route.id])}
            onClearHighlight={clearRouteHighlight}
            onProbeUpstream={handleProbeUpstream}
            onOpenDnsDiagnostic={openDnsDiagnostic}
            onToggle={handleToggle}
            onOpenInBrowser={openInBrowser}
            onEdit={openEditRoute}
            onDelete={requestDeleteRoute}
          />
        {/each}
      </div>
    {/if}

    {#if routeToDelete}
      <RouteDeleteModal
        route={routeToDelete}
        hasManagedHosts={hasManagedHostsOnDelete}
        bind:removeManagedHosts={removeManagedHostsOnDelete}
        loading={isDeletingRoute}
        oncancel={cancelDeleteRoute}
        onconfirm={confirmDeleteRoute}
      />
    {/if}

    <RouteModal
      bind:open={isRouteModalOpen}
      {routeToEdit}
      onsaved={(savedRoute) => {
        isRouteModalOpen = false;
        if (isTauriEnvironment()) {
          void domainService
            .diagnoseDomain(
              savedRoute.domain,
              undefined,
              savedRoute.target.host,
              savedRoute.target.port
            )
            .catch(() => {});
        }
      }}
    />

    <RoutePreviewModal
      bind:open={isPreviewModalOpen}
      onapplied={() => {
        isPreviewModalOpen = false;
      }}
    />

    <DnsDiagnosticModal
      domain={selectedDiagnosticDomain || ''}
      targetHost={selectedDiagnosticTarget?.host ?? null}
      targetPort={selectedDiagnosticTarget?.port ?? null}
      isOpen={isDiagnosticOpen}
      onClose={() => {
        isDiagnosticOpen = false;
      }}
    />
  </div>
</div>
