<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    Checkbox,
    Collapsible,
    CopyButton,
    Icon,
    Modal,
    Skeleton,
    cn,
  } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import {
    gatewayService,
    STORAGE_KEY_CUSTOM_BINARY,
  } from '../shared/gateway/gatewayService.svelte';
  import { settingsService } from '../shared/settings/settingsService.svelte';
  import type { CaddyDiscoveryResult, CaddyLifecycleOutcome } from '../types/gateway';
  import { classifyGatewayServiceErrorKey } from '../shared/gateway/gatewayErrors';
  import { routeService } from '../shared/routes/routeService.svelte';
  import GatewayConfigPanel from '../shared/gateway/GatewayConfigPanel.svelte';
  import GatewayCertificatesPanel from '../shared/certificates/GatewayCertificatesPanel.svelte';

  let isDetailsExpanded = $state(false);
  let isOperating = $state(false);
  let operatingAction = $state<
    'start' | 'stop' | 'restart' | 'install' | 'uninstall' | 'remove_files' | 'download' | null
  >(null);

  let isInstallModalOpen = $state(false);
  let installAutoStart = $state(true);
  let isDownloadModalOpen = $state(false);
  let downloadInstallService = $state(true);
  let downloadAutoStart = $state(true);
  let isUninstallModalOpen = $state(false);
  let uninstallRemoveFiles = $state(false);
  let isRemoveFilesModalOpen = $state(false);

  let discovery = $derived(gatewayService.discovery);
  let isChecking = $derived(gatewayService.isLoading);

  function formatServiceError(raw: string): string {
    const mappedKey = classifyGatewayServiceErrorKey(raw);
    return mappedKey ? t(mappedKey) : formatAppError(raw);
  }

  let customBinaryPathInput = $state('');

  let isRunning = $derived(
    discovery ? discovery.service_status === 'running' || discovery.process_running : false
  );
  let isInstalled = $derived(discovery ? discovery.is_installed : true);
  let hasRegisteredService = $derived(
    Boolean(discovery?.service_name && discovery.service_status !== 'not_found')
  );

  let liveRoutes = $derived(routeService.routes);
  let activeRoutesCount = $derived(liveRoutes.filter((r) => r.status === 'Active').length);

  const adminEndpoint = $derived(
    typeof discovery?.admin_api_status === 'object' && 'endpoint' in discovery.admin_api_status
      ? discovery.admin_api_status.endpoint
      : 'http://127.0.0.1:2019'
  );

  async function refreshDiscovery(overridePath?: string): Promise<void> {
    try {
      await gatewayService.refresh(overridePath);
      const activePath =
        overridePath !== undefined ? overridePath : settingsService.settings.caddyBinaryPath;
      if (activePath && !customBinaryPathInput) {
        customBinaryPathInput = activePath;
      }
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.serviceControlFailed'),
        formatServiceError(formatAppError(err))
      );
    }
  }

  async function handleConfigChanged(): Promise<void> {
    await refreshDiscovery();
    await routeService.loadRoutes();
    if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
      void import('@tauri-apps/api/event').then(({ emit }) => emit('locops://gateway-changed'));
    }
  }

  async function selectBinaryFile(): Promise<void> {
    try {
      const picked = await invoke<string | null>('gateway_caddy_select_binary');
      if (picked) {
        customBinaryPathInput = picked;
        if (typeof window !== 'undefined') {
          localStorage.setItem(STORAGE_KEY_CUSTOM_BINARY, picked);
        }
        void settingsService.patchSettings({ caddyBinaryPath: picked });
        await refreshDiscovery(picked);
        notificationService.success(t('gateway.pathSaved'), picked);
      }
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.serviceControlFailed'),
        formatServiceError(formatAppError(err))
      );
    }
  }

  async function applyCustomPath(): Promise<void> {
    const trimmed = customBinaryPathInput.trim();
    if (!trimmed) {
      await resetCustomPath();
      return;
    }
    if (typeof window !== 'undefined') {
      localStorage.setItem(STORAGE_KEY_CUSTOM_BINARY, trimmed);
    }
    void settingsService.patchSettings({ caddyBinaryPath: trimmed });
    await refreshDiscovery(trimmed);
    if (discovery?.is_installed) {
      notificationService.success(t('gateway.pathSaved'), trimmed);
    } else {
      notificationService.warning(t('gateway.invalidPath'), trimmed);
    }
  }

  async function resetCustomPath(): Promise<void> {
    customBinaryPathInput = '';
    if (typeof window !== 'undefined') {
      localStorage.removeItem(STORAGE_KEY_CUSTOM_BINARY);
    }
    void settingsService.patchSettings({ caddyBinaryPath: null });
    await refreshDiscovery('');
    notificationService.info(t('gateway.pathReset'), '');
  }

  async function checkHealth(): Promise<void> {
    await refreshDiscovery();
    if (discovery?.process_running || discovery?.service_status === 'running') {
      notificationService.success(t('gateway.activeTitle'), t('gateway.activeDesc'));
    } else if (!discovery?.is_installed) {
      notificationService.warning(t('gateway.notInstalledTitle'), t('gateway.notInstalledDesc'));
    } else {
      notificationService.info(t('gateway.stoppedTitle'), t('gateway.stoppedDesc'));
    }
  }

  function emitGatewayChanged(): void {
    if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
      void import('@tauri-apps/api/event').then(({ emit }) => emit('locops://gateway-changed'));
    }
  }

  function formatLifecycleSuccess(
    action: 'start' | 'stop' | 'restart' | 'install' | 'uninstall',
    serviceName?: string | null
  ): string {
    const service = serviceName ?? 'locops-caddy';
    switch (action) {
      case 'start':
        return t('gateway.toast.started', { service });
      case 'stop':
        return t('gateway.toast.stopped', { service });
      case 'restart':
        return t('gateway.toast.restarted', { service });
      case 'install':
        return t('gateway.toast.installed', { service });
      case 'uninstall':
        return t('gateway.toast.uninstalled', { service });
    }
  }

  async function performAction(action: 'start' | 'stop' | 'restart'): Promise<void> {
    if (isOperating) return;
    isOperating = true;
    operatingAction = action;
    try {
      const customPath =
        customBinaryPathInput && customBinaryPathInput.trim() !== ''
          ? customBinaryPathInput.trim()
          : settingsService.settings.caddyBinaryPath;

      const outcome = await invoke<CaddyLifecycleOutcome>(`gateway_caddy_${action}`, {
        serviceName: discovery?.service_name ?? null,
        customBinaryPath: customPath && customPath.trim() !== '' ? customPath.trim() : null,
      });
      gatewayService.setDiscovery(outcome.discovery);
      emitGatewayChanged();
      const sendDesktop = notificationService.settings.notify_gateway_status;
      if (outcome.success) {
        notificationService.success(
          t('gateway.serviceControlSuccess'),
          formatLifecycleSuccess(action, outcome.discovery.service_name ?? discovery?.service_name),
          sendDesktop
        );
      } else {
        notificationService.error(
          t('gateway.serviceControlFailed'),
          formatServiceError(outcome.message),
          sendDesktop
        );
      }
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.serviceControlFailed'),
        formatServiceError(formatAppError(err)),
        notificationService.settings.notify_gateway_status
      );
    } finally {
      isOperating = false;
      operatingAction = null;
    }
  }

  async function confirmDownloadBundledCaddy(): Promise<void> {
    if (isOperating) return;
    isOperating = true;
    operatingAction = 'download';
    try {
      const discoveryResult = await invoke<CaddyDiscoveryResult>('gateway_caddy_download_bundled', {
        installService: downloadInstallService,
        autoStart: downloadInstallService ? downloadAutoStart : false,
      });
      gatewayService.setDiscovery(discoveryResult);
      emitGatewayChanged();
      const sendDesktop = notificationService.settings.notify_gateway_status;
      notificationService.success(
        t('gateway.downloadSuccess'),
        t(
          downloadInstallService
            ? 'gateway.toast.downloadedAndInstalled'
            : 'gateway.toast.downloaded',
          {
            service: discoveryResult.service_name ?? 'locops-caddy',
          }
        ),
        sendDesktop
      );
      isDownloadModalOpen = false;
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.downloadFailed'),
        formatServiceError(formatAppError(err)),
        notificationService.settings.notify_gateway_status
      );
    } finally {
      isOperating = false;
      operatingAction = null;
    }
  }

  async function confirmInstallService(): Promise<void> {
    if (isOperating) return;
    isOperating = true;
    operatingAction = 'install';
    try {
      const outcome = await invoke<CaddyLifecycleOutcome>('gateway_caddy_install_service', {
        autoStart: installAutoStart,
      });
      gatewayService.setDiscovery(outcome.discovery);
      emitGatewayChanged();
      const sendDesktop = notificationService.settings.notify_gateway_status;
      if (outcome.success) {
        notificationService.success(
          t('gateway.serviceControlSuccess'),
          formatLifecycleSuccess('install', outcome.discovery.service_name),
          sendDesktop
        );
        isInstallModalOpen = false;
      } else {
        notificationService.error(
          t('gateway.serviceControlFailed'),
          formatServiceError(outcome.message),
          sendDesktop
        );
      }
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.serviceControlFailed'),
        formatServiceError(formatAppError(err)),
        notificationService.settings.notify_gateway_status
      );
    } finally {
      isOperating = false;
      operatingAction = null;
    }
  }

  async function confirmUninstallService(): Promise<void> {
    if (isOperating) return;
    isOperating = true;
    operatingAction = 'uninstall';
    const prevService = discovery?.service_name;
    try {
      const outcome = await invoke<CaddyLifecycleOutcome>('gateway_caddy_uninstall_service', {
        serviceName: discovery?.service_name ?? null,
        removeBundledFiles: Boolean(discovery?.bundled_binary_path) && uninstallRemoveFiles,
      });
      gatewayService.setDiscovery(outcome.discovery);
      emitGatewayChanged();
      const sendDesktop = notificationService.settings.notify_gateway_status;
      if (outcome.success) {
        notificationService.success(
          t('gateway.serviceControlSuccess'),
          formatLifecycleSuccess('uninstall', prevService),
          sendDesktop
        );
        isUninstallModalOpen = false;
      } else {
        notificationService.error(
          t('gateway.serviceControlFailed'),
          formatServiceError(outcome.message),
          sendDesktop
        );
      }
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.serviceControlFailed'),
        formatServiceError(formatAppError(err)),
        notificationService.settings.notify_gateway_status
      );
    } finally {
      isOperating = false;
      operatingAction = null;
    }
  }

  async function confirmRemoveBundledFiles(): Promise<void> {
    if (isOperating) return;
    isOperating = true;
    operatingAction = 'remove_files';
    try {
      await invoke<boolean>('gateway_caddy_remove_bundled_files');
      await refreshDiscovery();
      emitGatewayChanged();
      notificationService.success(
        t('gateway.removeFilesSuccess'),
        undefined,
        notificationService.settings.notify_gateway_status
      );
      isRemoveFilesModalOpen = false;
    } catch (err: unknown) {
      notificationService.error(
        t('gateway.removeFilesFailed'),
        formatServiceError(formatAppError(err)),
        notificationService.settings.notify_gateway_status
      );
    } finally {
      isOperating = false;
      operatingAction = null;
    }
  }

  function navigateToRoutes(): void {
    navigationStore.setView('routes');
  }

  onMount(() => {
    const saved = settingsService.settings.caddyBinaryPath;
    if (saved) {
      customBinaryPathInput = saved;
    }
    if (!gatewayService.discovery) {
      void refreshDiscovery();
    }
    void routeService.loadRoutes();
  });
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-gateway"
  aria-labelledby="tab-gateway"
>
  <div class="mx-auto flex max-w-[1160px] flex-col gap-6 pb-10">
    <!-- View Header -->
    <header
      class="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-4"
    >
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2.5">
          <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">
            {t('gateway.title')}
          </h1>
        </div>
        <p class="m-0 text-sm text-secondary-fg">{t('gateway.description')}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" onclick={checkHealth} disabled={isChecking}>
          <Icon name="refresh-cw" size={14} class={cn(isChecking && 'animate-spin')} />
          <span>{t('gateway.checkHealth')}</span>
        </Button>
      </div>
    </header>

    <!-- Hero Status Panel -->
    {#if !discovery && isChecking}
      <div
        class="flex flex-col gap-4 rounded-[var(--radius-lg)] border border-border-subtle bg-surface p-5"
        aria-busy="true"
      >
        <Skeleton width="180px" height="20px" />
        <Skeleton width="58%" height="16px" />
        <div class="grid grid-cols-1 gap-3 pt-2 md:grid-cols-3">
          <Skeleton height="84px" rounded="var(--radius-md)" />
          <Skeleton height="84px" rounded="var(--radius-md)" />
          <Skeleton height="84px" rounded="var(--radius-md)" />
        </div>
      </div>
    {:else}
      <section
        class="overflow-hidden rounded-[var(--radius-lg)] border border-border-subtle bg-surface"
      >
        <div class="flex flex-col gap-4 p-5 lg:p-6">
          <!-- Status Row -->
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center gap-2.5">
              <span class="relative flex size-2.5 shrink-0 items-center justify-center">
                {#if isRunning}
                  <span
                    class="absolute inline-flex size-full animate-ping rounded-full bg-success-fg opacity-45"
                  ></span>
                {/if}
                <span
                  class={cn(
                    'relative inline-flex size-2.5 rounded-full',
                    isRunning ? 'bg-success-fg' : !isInstalled ? 'bg-muted-fg' : 'bg-warning-fg'
                  )}
                ></span>
              </span>
              <span class="text-sm font-semibold text-foreground">
                {#if isRunning}
                  {t('gateway.activeTitle')}
                {:else if !isInstalled}
                  {t('gateway.notInstalledTitle')}
                {:else}
                  {t('gateway.stoppedTitle')}
                {/if}
              </span>
            </div>

            <Badge
              variant={isRunning ? 'success' : !isInstalled ? 'neutral' : 'warning'}
              size="sm"
              dot
              pill
            >
              {#if isRunning}
                {t('gateway.statusRunning')}
              {:else if !isInstalled}
                {t('gateway.statusNotInstalled')}
              {:else}
                {t('gateway.statusStopped')}
              {/if}
            </Badge>
          </div>

          <!-- Description & Binary Path -->
          <div class="flex flex-col gap-2">
            <h2 class="m-0 text-base font-semibold text-foreground">
              {#if isRunning}
                {t('gateway.activeDesc')}
              {:else if !isInstalled}
                {t('gateway.notInstalledDesc')}
              {:else}
                {t('gateway.stoppedDesc')}
              {/if}
            </h2>
            <p class="m-0 text-[13px] text-secondary-fg">{t('gateway.heroSubtext')}</p>

            {#if isInstalled && discovery?.binary_path}
              <div
                class="mt-1 flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
              >
                <span class="font-medium text-muted-fg">
                  {discovery.service_name
                    ? t('gateway.serviceExecutableLabel', { name: discovery.service_name })
                    : t('gateway.detectedBinaryLabel')}
                </span>
                <code class="min-w-0 flex-1 truncate font-mono text-foreground">
                  {discovery.binary_path}
                </code>
                <CopyButton text={discovery.binary_path} title={t('common.copyPath')} />
              </div>
            {:else if !isInstalled}
              <div
                class="mt-1 flex flex-col gap-3 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg/50 p-3.5"
              >
                <div class="flex flex-wrap items-center justify-between gap-2.5">
                  <div class="flex flex-col gap-0.5">
                    <span class="text-xs font-semibold text-foreground">
                      {t('gateway.downloadBundledTitle')}
                    </span>
                    <span class="text-xs text-secondary-fg">
                      {t('gateway.downloadBundledDesc')}
                    </span>
                  </div>
                  <Button
                    variant="primary"
                    size="sm"
                    loading={operatingAction === 'download'}
                    disabled={isOperating || isChecking}
                    onclick={() => {
                      downloadInstallService = true;
                      downloadAutoStart = true;
                      isDownloadModalOpen = true;
                    }}
                  >
                    {#if operatingAction !== 'download'}
                      <Icon name="download" size={13} />
                    {/if}
                    <span>{t('gateway.downloadBundledCaddy')}</span>
                  </Button>
                </div>
                <div class="border-t border-border-subtle pt-2.5 flex flex-col gap-2">
                  <div class="flex flex-col gap-0.5">
                    <span class="text-xs font-semibold text-warning-fg">
                      {t('gateway.customPathTitle')}
                    </span>
                    <span class="text-xs text-secondary-fg">{t('gateway.customPathDesc')}</span>
                  </div>
                  <div class="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      bind:value={customBinaryPathInput}
                      placeholder={t('gateway.customPathPlaceholder')}
                      class="h-[var(--density-control-height-sm)] min-w-[220px] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
                    />
                    <Button variant="secondary" size="sm" onclick={selectBinaryFile}>
                      {t('gateway.browseFile')}
                    </Button>
                    <Button variant="primary" size="sm" onclick={applyCustomPath}>
                      {t('gateway.applyPath')}
                    </Button>
                    {#if customBinaryPathInput}
                      <Button variant="outline" size="sm" onclick={resetCustomPath}>
                        {t('gateway.resetPath')}
                      </Button>
                    {/if}
                  </div>
                </div>
              </div>
            {/if}

            <!-- Lifecycle Controls -->
            {#if isInstalled}
              <div class="flex flex-wrap items-center gap-2 pt-2">
                {#if hasRegisteredService && !isRunning}
                  <Button
                    variant="primary"
                    size="sm"
                    loading={operatingAction === 'start'}
                    onclick={() => performAction('start')}
                    disabled={isOperating || isChecking}
                  >
                    {#if operatingAction !== 'start'}
                      <Icon name="play" size={13} />
                    {/if}
                    <span>
                      {operatingAction === 'start' ? t('gateway.operating') : t('gateway.start')}
                    </span>
                  </Button>
                {:else if isRunning}
                  <Button
                    variant="secondary"
                    size="sm"
                    onclick={() => performAction('restart')}
                    disabled={isOperating || isChecking}
                  >
                    <Icon
                      name="rotate-cw"
                      size={13}
                      class={cn(operatingAction === 'restart' && 'animate-spin')}
                    />
                    <span>
                      {operatingAction === 'restart'
                        ? t('gateway.operating')
                        : t('gateway.restart')}
                    </span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onclick={() => performAction('stop')}
                    disabled={isOperating || isChecking}
                  >
                    <Icon name="square" size={12} />
                    <span>
                      {operatingAction === 'stop' ? t('gateway.operating') : t('gateway.stop')}
                    </span>
                  </Button>
                {/if}
                {#if discovery?.bundled_binary_path && !hasRegisteredService}
                  <Button
                    variant={isRunning ? 'secondary' : 'primary'}
                    size="sm"
                    loading={operatingAction === 'install'}
                    onclick={() => {
                      installAutoStart = true;
                      isInstallModalOpen = true;
                    }}
                    disabled={isOperating || isChecking}
                  >
                    {#if operatingAction !== 'install'}
                      <Icon name="plus" size={13} />
                    {/if}
                    <span>{t('gateway.installService')}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    loading={operatingAction === 'remove_files'}
                    onclick={() => (isRemoveFilesModalOpen = true)}
                    disabled={isOperating || isChecking}
                  >
                    <Icon name="trash" size={12} />
                    <span>{t('gateway.removeBundledFiles')}</span>
                  </Button>
                {:else if !discovery?.bundled_binary_path}
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={operatingAction === 'download'}
                    onclick={() => {
                      downloadInstallService = !hasRegisteredService;
                      downloadAutoStart = !hasRegisteredService;
                      isDownloadModalOpen = true;
                    }}
                    disabled={isOperating || isChecking}
                  >
                    {#if operatingAction !== 'download'}
                      <Icon name="download" size={13} />
                    {/if}
                    <span>{t('gateway.downloadBundledCaddy')}</span>
                  </Button>
                {/if}
                {#if discovery?.bundled_binary_path && hasRegisteredService}
                  <Button
                    variant="outline"
                    size="sm"
                    loading={operatingAction === 'uninstall'}
                    onclick={() => {
                      uninstallRemoveFiles = false;
                      isUninstallModalOpen = true;
                    }}
                    disabled={isOperating || isChecking}
                  >
                    <Icon name="trash" size={12} />
                    <span>{t('gateway.uninstallService')}</span>
                  </Button>
                {:else if hasRegisteredService}
                  <Button
                    variant="outline"
                    size="sm"
                    loading={operatingAction === 'uninstall'}
                    onclick={() => {
                      uninstallRemoveFiles = false;
                      isUninstallModalOpen = true;
                    }}
                    disabled={isOperating || isChecking}
                  >
                    <Icon name="trash" size={12} />
                    <span>{t('gateway.uninstallService')}</span>
                  </Button>
                {/if}
              </div>
            {/if}
          </div>
        </div>

        <!-- 3-Column Hairline Metrics Strip -->
        <div
          class="grid grid-cols-1 divide-y divide-border-subtle border-t border-border-subtle bg-canvas/35 md:grid-cols-3 md:divide-x md:divide-y-0"
        >
          <div class="flex flex-col gap-1.5 px-5 py-4">
            <span class="text-xs font-medium text-muted-fg">{t('gateway.portsTitle')}</span>
            <div class="flex flex-wrap items-center gap-1.5">
              {#if discovery && discovery.listening_ports.length > 0}
                {#each discovery.listening_ports as port (port)}
                  <Badge variant="info" size="sm">
                    <span class="font-mono">
                      {port}
                      {port === 80 ? 'HTTP' : port === 443 ? 'HTTPS' : port === 2019 ? 'Admin' : ''}
                    </span>
                  </Badge>
                {/each}
              {:else}
                <Badge variant="neutral" size="sm">{t('gateway.noListeners')}</Badge>
              {/if}
            </div>
            <span class="text-xs text-secondary-fg">
              {isRunning ? t('gateway.listenersActive') : t('gateway.serviceInactive')}
            </span>
          </div>

          <button
            type="button"
            onclick={navigateToRoutes}
            class="group flex flex-col gap-1.5 px-5 py-4 text-left transition-colors hover:bg-surface-hover/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span class="text-xs font-medium text-muted-fg">{t('nav.routes')}</span>
            <div class="flex items-baseline gap-2">
              <span class="font-mono text-xl font-bold text-foreground tabular-nums">
                {activeRoutesCount}
              </span>
              <span class="text-xs text-secondary-fg">{t('gateway.activeRoutesSuffix')}</span>
            </div>
            <span class="inline-flex items-center gap-1 text-xs font-medium text-accent">
              <span>{t('gateway.goToRoutes')}</span>
              <Icon
                name="chevron-right"
                size={12}
                class="transition-transform group-hover:translate-x-0.5"
              />
            </span>
          </button>

          <div class="flex flex-col gap-1.5 px-5 py-4">
            <span class="text-xs font-medium text-muted-fg">{t('gateway.engineTitle')}</span>
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-mono text-base font-semibold text-foreground">
                {discovery?.version
                  ? `Caddy v${discovery.version.replace(/^v+/i, '')}`
                  : isInstalled
                    ? 'Caddy'
                    : t('gateway.notInstalledShort')}
              </span>
              {#if discovery?.is_bundled_binary}
                <Badge variant="info" size="sm">{t('gateway.bundledBadge')}</Badge>
              {/if}
            </div>
            <span class="text-xs text-secondary-fg">
              {discovery?.is_bundled_binary
                ? t('gateway.bundledPathUsed')
                : discovery?.found_in_path
                  ? t('gateway.foundInPath')
                  : discovery?.binary_path
                    ? t('gateway.customPathUsed')
                    : t('gateway.binaryNotFound')}
            </span>
          </div>
        </div>
      </section>
    {/if}

    <GatewayConfigPanel {discovery} onConfigChanged={handleConfigChanged} />

    <GatewayCertificatesPanel />

    <!-- Technical Diagnostics Collapsible -->
    <Collapsible
      bind:open={isDetailsExpanded}
      title={t('gateway.detailsTitle')}
      subtitle={isDetailsExpanded ? t('gateway.detailsToggleHide') : t('gateway.detailsToggleShow')}
    >
      <div class="flex flex-col divide-y divide-border-subtle text-[13px]">
        <div class="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
          <span class="font-medium text-muted-fg">{t('gateway.adminApiEndpointLabel')}</span>
          <div class="flex items-center gap-1.5">
            <Badge
              variant={typeof discovery?.admin_api_status === 'object' &&
              discovery.admin_api_status.status === 'reachable'
                ? 'success'
                : 'neutral'}
              size="sm"
              dot
            >
              {typeof discovery?.admin_api_status === 'object' &&
              discovery.admin_api_status.status === 'reachable'
                ? t('gateway.adminApiReachable')
                : t('gateway.adminApiUnreachable')}
            </Badge>
            <code
              class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-xs text-foreground"
            >
              {adminEndpoint}
            </code>
            <CopyButton text={adminEndpoint} title={t('common.copy')} />
          </div>
        </div>

        <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
          <span class="font-medium text-muted-fg">{t('gateway.serviceNameLabel')}</span>
          {#if hasRegisteredService && discovery?.service_name}
            <code class="font-mono text-xs text-foreground">{discovery.service_name}</code>
          {:else}
            <span class="text-xs text-muted-fg">{t('gateway.serviceNotRegistered')}</span>
          {/if}
        </div>

        <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
          <span class="font-medium text-muted-fg">{t('gateway.bundledBinaryPathLabel')}</span>
          {#if discovery?.bundled_binary_path}
            <div class="flex items-center gap-1.5 min-w-0 max-w-full">
              <code class="truncate font-mono text-xs text-foreground">
                {discovery.bundled_binary_path}
              </code>
              <CopyButton text={discovery.bundled_binary_path} title={t('common.copyPath')} />
            </div>
          {:else}
            <span class="text-xs text-muted-fg">{t('gateway.notInstalledShort')}</span>
          {/if}
        </div>

        <div class="flex flex-col gap-2 pt-3">
          <span class="font-medium text-muted-fg">{t('gateway.customPathTitle')}</span>
          <div class="flex flex-wrap items-center gap-2">
            <input
              type="text"
              bind:value={customBinaryPathInput}
              placeholder={t('gateway.customPathPlaceholder')}
              class="h-[var(--density-control-height-sm)] min-w-[240px] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
            />
            <Button variant="secondary" size="sm" onclick={selectBinaryFile}>
              {t('gateway.browseFile')}
            </Button>
            <Button variant="primary" size="sm" onclick={applyCustomPath}>
              {t('gateway.applyPath')}
            </Button>
            {#if customBinaryPathInput}
              <Button variant="outline" size="sm" onclick={resetCustomPath}>
                {t('gateway.resetPath')}
              </Button>
            {/if}
          </div>
          {#if hasRegisteredService}
            <span class="text-xs text-muted-fg">{t('gateway.windowsBinaryNote')}</span>
          {/if}
          {#if discovery?.binary_path}
            <span class="text-xs text-secondary-fg">
              {discovery?.found_in_path
                ? t('gateway.detectedInPathLabel')
                : t('gateway.detectedBinaryShort')}:
              <code class="ml-1 font-mono text-foreground">{discovery.binary_path}</code>
            </span>
          {/if}
        </div>
      </div>
    </Collapsible>
  </div>
</div>

<!-- Download & Install Bundled Caddy Modal -->
<Modal
  bind:open={isDownloadModalOpen}
  title={t('gateway.downloadModalTitle')}
  description={t('gateway.downloadModalDesc')}
  size="sm"
  testId="gateway-download-caddy-modal"
>
  <div class="flex flex-col gap-3">
    <Checkbox
      bind:checked={downloadInstallService}
      label={t('gateway.downloadInstallServiceLabel')}
      description={t('gateway.downloadInstallServiceDesc')}
      disabled={isOperating}
      testId="gateway-download-install-service-checkbox"
    />
    <Checkbox
      bind:checked={downloadAutoStart}
      label={t('gateway.downloadAutoStartLabel')}
      description={t('gateway.downloadAutoStartDesc')}
      disabled={isOperating || !downloadInstallService}
      testId="gateway-download-autostart-checkbox"
    />
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isDownloadModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="primary"
        size="sm"
        loading={operatingAction === 'download'}
        disabled={isOperating}
        onclick={confirmDownloadBundledCaddy}
      >
        {operatingAction === 'download'
          ? t('gateway.downloadDownloading')
          : t('gateway.downloadConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Install Managed Caddy Service Modal -->
<Modal
  bind:open={isInstallModalOpen}
  title={t('gateway.installModalTitle')}
  description={t('gateway.installModalDesc')}
  size="sm"
  testId="gateway-install-service-modal"
>
  <div class="flex flex-col gap-3">
    <Checkbox
      bind:checked={installAutoStart}
      label={t('gateway.installAutoStartLabel')}
      description={t('gateway.installAutoStartDesc')}
      disabled={isOperating}
      testId="gateway-install-autostart-checkbox"
    />
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isInstallModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="primary"
        size="sm"
        loading={operatingAction === 'install'}
        disabled={isOperating}
        onclick={confirmInstallService}
      >
        {operatingAction === 'install' ? t('gateway.operating') : t('gateway.installConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Uninstall Caddy Service Modal -->
<Modal
  bind:open={isUninstallModalOpen}
  title={t('gateway.uninstallModalTitle')}
  description={t('gateway.uninstallModalDesc', {
    serviceName: discovery?.service_name ?? 'locops-caddy',
  })}
  size="sm"
  testId="gateway-uninstall-service-modal"
>
  <div class="flex flex-col gap-3">
    {#if discovery?.bundled_binary_path}
      <Checkbox
        bind:checked={uninstallRemoveFiles}
        label={t('gateway.uninstallRemoveFilesLabel')}
        disabled={isOperating}
        testId="gateway-uninstall-remove-files-checkbox"
      />
    {/if}
    {#if !discovery?.is_bundled_binary}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3 py-2.5 text-xs text-warning-fg"
      >
        <Icon name="alert-triangle" size={14} class="mt-0.5 shrink-0" />
        <span>{t('gateway.uninstallExternalNote')}</span>
      </div>
    {/if}
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isUninstallModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="danger"
        size="sm"
        loading={operatingAction === 'uninstall'}
        disabled={isOperating}
        onclick={confirmUninstallService}
      >
        {operatingAction === 'uninstall'
          ? t('gateway.operating')
          : t('gateway.uninstallConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Remove Bundled Caddy Files Modal -->
<Modal
  bind:open={isRemoveFilesModalOpen}
  title={t('gateway.removeFilesModalTitle')}
  description={t('gateway.removeFilesModalDesc', {
    path: discovery?.bundled_binary_path ?? '',
  })}
  size="sm"
  testId="gateway-remove-files-modal"
>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isRemoveFilesModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="danger"
        size="sm"
        loading={operatingAction === 'remove_files'}
        disabled={isOperating}
        onclick={confirmRemoveBundledFiles}
      >
        {operatingAction === 'remove_files'
          ? t('gateway.operating')
          : t('gateway.removeFilesConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>
