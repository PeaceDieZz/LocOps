<script lang="ts">
  import { onMount } from 'svelte';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import { Button, Icon, cn } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import { gatewayService } from '../shared/gateway/gatewayService.svelte';
  import { settingsService } from '../shared/settings/settingsService.svelte';
  import { classifyGatewayServiceErrorKey } from '../shared/gateway/gatewayErrors';
  import { routeService } from '../shared/routes/routeService.svelte';
  import GatewayConfigPanel from '../shared/gateway/GatewayConfigPanel.svelte';
  import GatewayCertificatesPanel from '../shared/certificates/GatewayCertificatesPanel.svelte';
  import GatewayHeroPanel from '../shared/gateway/GatewayHeroPanel.svelte';
  import GatewayDiagnosticsSection from '../shared/gateway/GatewayDiagnosticsSection.svelte';
  import GatewayServiceModals from '../shared/gateway/GatewayServiceModals.svelte';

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
      const picked = await gatewayService.selectBinary();
      if (picked) {
        customBinaryPathInput = picked;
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

      const outcome = await gatewayService.controlService(
        action,
        discovery?.service_name ?? null,
        customPath && customPath.trim() !== '' ? customPath.trim() : null
      );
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
      const discoveryResult = await gatewayService.downloadBundled(
        downloadInstallService,
        downloadInstallService ? downloadAutoStart : false
      );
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
      const outcome = await gatewayService.installService(installAutoStart);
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
      const outcome = await gatewayService.uninstallService(
        discovery?.service_name ?? null,
        Boolean(discovery?.bundled_binary_path) && uninstallRemoveFiles
      );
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
      await gatewayService.removeBundledFiles();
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
    <GatewayHeroPanel
      {discovery}
      {isChecking}
      {isRunning}
      {isInstalled}
      {hasRegisteredService}
      {activeRoutesCount}
      {isOperating}
      {operatingAction}
      bind:customBinaryPathInput
      onPerformAction={performAction}
      onOpenDownloadModal={(installService, autoStart) => {
        downloadInstallService = installService;
        downloadAutoStart = autoStart;
        isDownloadModalOpen = true;
      }}
      onOpenInstallModal={() => {
        installAutoStart = true;
        isInstallModalOpen = true;
      }}
      onOpenUninstallModal={() => {
        uninstallRemoveFiles = false;
        isUninstallModalOpen = true;
      }}
      onOpenRemoveFilesModal={() => {
        isRemoveFilesModalOpen = true;
      }}
      onSelectBinaryFile={selectBinaryFile}
      onApplyCustomPath={applyCustomPath}
      onResetCustomPath={resetCustomPath}
      onNavigateToRoutes={navigateToRoutes}
    />

    <GatewayConfigPanel {discovery} onConfigChanged={handleConfigChanged} />

    <GatewayCertificatesPanel />

    <!-- Technical Diagnostics Collapsible -->
    <GatewayDiagnosticsSection
      bind:open={isDetailsExpanded}
      {discovery}
      {hasRegisteredService}
      {adminEndpoint}
      bind:customBinaryPathInput
      onSelectBinaryFile={selectBinaryFile}
      onApplyCustomPath={applyCustomPath}
      onResetCustomPath={resetCustomPath}
    />
  </div>
</div>

<GatewayServiceModals
  {discovery}
  {isOperating}
  {operatingAction}
  bind:isDownloadModalOpen
  bind:downloadInstallService
  bind:downloadAutoStart
  onConfirmDownload={confirmDownloadBundledCaddy}
  bind:isInstallModalOpen
  bind:installAutoStart
  onConfirmInstall={confirmInstallService}
  bind:isUninstallModalOpen
  bind:uninstallRemoveFiles
  onConfirmUninstall={confirmUninstallService}
  bind:isRemoveFilesModalOpen
  onConfirmRemoveFiles={confirmRemoveBundledFiles}
/>
