<script lang="ts">
  import { onMount } from 'svelte';
  import { emit, listen } from '@tauri-apps/api/event';
  import { localizationStore, t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import { themeStore } from '../shared/theme';
  import { settingsService } from '../shared/settings/settingsService.svelte';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { gatewayService } from '../shared/gateway/gatewayService.svelte';
  import { classifyGatewayServiceErrorKey } from '../shared/gateway/gatewayErrors';
  import { routeService } from '../shared/routes/routeService.svelte';
  import { isTauriEnvironment } from '../shared/layout/window';
  import { trayService } from '../shared/layout/trayService.svelte';
  import { Badge, Button, Icon, Switch, densityStore, cn } from '../shared/ui';
  import locopsLogo from '../assets/locops-logo.png';
  import type { NavigationView } from '../types/navigation';
  import type { AppSettings } from '../types/settings';
  import type { DensityMode, IconName } from '../types/tokens';

  interface TrayOpenedPayload {
    mainVisible: boolean;
    minimizeToTray: boolean;
  }

  let mainVisible = $state(true);
  let minimizeToTray = $state(true);
  let operatingAction = $state<'start' | 'stop' | 'restart' | null>(null);
  let actionError = $state<string | null>(null);
  let popupRootEl = $state<HTMLDivElement | null>(null);
  let isReady = $state(false);
  let lastReportedHeight = 0;

  function syncPopupHeight(): void {
    if (!popupRootEl || !isTauriEnvironment()) return;
    const measured = Math.ceil(popupRootEl.getBoundingClientRect().height);
    if (measured > 0 && Math.abs(measured - lastReportedHeight) >= 1) {
      lastReportedHeight = measured;
      void trayService.resizeMenu(measured);
    }
  }

  let discovery = $derived(gatewayService.discovery);
  let isInstalled = $derived(discovery ? discovery.is_installed : true);
  let hasRegisteredService = $derived(
    Boolean(discovery?.service_name && discovery.service_status !== 'not_found')
  );
  let isRunning = $derived(
    discovery ? discovery.service_status === 'running' || discovery.process_running : false
  );
  let activeRoutesCount = $derived(routeService.routes.filter((r) => r.status === 'Active').length);
  let totalRoutesCount = $derived(routeService.routes.length);

  const navActions: Array<{ view: NavigationView; labelKey: string; icon: IconName }> = [
    { view: 'projects', labelKey: 'tray.openProjects', icon: 'folder' },
    { view: 'routes', labelKey: 'tray.openRoutes', icon: 'network' },
    { view: 'gateway', labelKey: 'tray.openGateway', icon: 'server' },
    { view: 'ports', labelKey: 'tray.openPorts', icon: 'shield' },
    { view: 'settings', labelKey: 'tray.openSettings', icon: 'settings' },
  ];

  function formatServiceError(raw: string): string {
    const mapped = classifyGatewayServiceErrorKey(raw);
    return mapped ? t(mapped) : formatAppError(raw);
  }

  async function refreshRuntimeState(): Promise<void> {
    if (!isTauriEnvironment()) return;
    try {
      const [visible, minToTray] = await Promise.all([
        trayService.getMainVisible(),
        trayService.getMinimizeToTray(),
      ]);
      mainVisible = visible;
      minimizeToTray = minToTray;
    } catch (err) {
      console.warn('Failed to refresh tray window flags:', err);
    }
    await Promise.all([gatewayService.refresh(), routeService.loadRoutes()]);
  }

  async function handleGatewayAction(action: 'start' | 'stop' | 'restart'): Promise<void> {
    if (operatingAction || !isTauriEnvironment()) return;
    operatingAction = action;
    actionError = null;
    try {
      const customBinary = settingsService.settings.caddyBinaryPath;
      const cleanPath = customBinary && customBinary.trim() !== '' ? customBinary.trim() : null;

      const outcome = await gatewayService.controlService(
        action,
        discovery?.service_name ?? null,
        cleanPath
      );
      await emit('locops://gateway-changed');
      if (!outcome.success) {
        actionError = formatServiceError(outcome.message);
        if (notificationService.settings.notify_gateway_status) {
          void notificationService.sendDesktopNotification(
            t('gateway.serviceControlFailed'),
            actionError
          );
        }
      } else if (notificationService.settings.notify_gateway_status) {
        const toastBodyKey =
          action === 'start'
            ? 'gateway.toast.started'
            : action === 'stop'
              ? 'gateway.toast.stopped'
              : 'gateway.toast.restarted';
        const serviceName =
          outcome.discovery.service_name ?? discovery?.service_name ?? 'locops-caddy';
        void notificationService.sendDesktopNotification(
          t('gateway.serviceControlSuccess'),
          t(toastBodyKey, { service: serviceName })
        );
      }
    } catch (err: unknown) {
      actionError = formatServiceError(formatAppError(err));
      if (notificationService.settings.notify_gateway_status) {
        void notificationService.sendDesktopNotification(
          t('gateway.serviceControlFailed'),
          actionError
        );
      }
    } finally {
      operatingAction = null;
    }
  }

  async function handleToggleMain(): Promise<void> {
    if (!isTauriEnvironment()) return;
    try {
      mainVisible = await trayService.toggleMainWindow();
    } catch (err) {
      console.warn('Failed to toggle main window:', err);
    }
  }

  async function handleNavigate(view: NavigationView): Promise<void> {
    if (!isTauriEnvironment()) return;
    try {
      await trayService.showMainAndNavigate(view);
    } catch (err) {
      console.warn('Failed to navigate from tray popup:', err);
    }
  }

  async function handleMinimizeToggle(enabled: boolean): Promise<void> {
    minimizeToTray = enabled;
    if (!isTauriEnvironment()) return;
    try {
      await Promise.all([
        trayService.setMinimizeToTray(enabled),
        settingsService.patchSettings({ minimizeToTray: enabled }),
      ]);
      notificationService.hydrateFromAppSettings(settingsService.settings, false);
    } catch (err) {
      console.warn('Failed to update minimize_to_tray from tray popup:', err);
    }
  }

  async function handleQuit(): Promise<void> {
    if (!isTauriEnvironment()) return;
    await trayService.quitApp();
  }

  function handleKeyDown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && isTauriEnvironment()) {
      event.preventDefault();
      void trayService.hideMenu();
    }
  }

  onMount(() => {
    densityStore.applyToDOM();
    window.addEventListener('keydown', handleKeyDown);

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && popupRootEl) {
      resizeObserver = new ResizeObserver(() => {
        syncPopupHeight();
      });
      resizeObserver.observe(popupRootEl);
    }

    let disposed = false;
    const unlisteners: Array<() => void> = [];
    const readyFallbackTimer = window.setTimeout(() => {
      if (!disposed) {
        isReady = true;
      }
    }, 800);

    void (async () => {
      try {
        const fontsReady =
          typeof document !== 'undefined' && document.fonts?.ready
            ? document.fonts.ready.catch(() => undefined)
            : Promise.resolve();
        const [loaded] = await Promise.all([
          settingsService.initialize(),
          localizationStore.loadCatalog(),
          fontsReady,
        ]);
        if (disposed) return;

        notificationService.hydrateFromAppSettings(loaded, false);
        await localizationStore.switchLocale(loaded.locale, false);
        await themeStore.init();
        await themeStore.applyTheme(loaded.themeId, false, false);
        const validDensity: DensityMode = loaded.density === 'compact' ? 'compact' : 'comfortable';
        densityStore.setDensity(validDensity, false);
        await refreshRuntimeState();
        syncPopupHeight();
        await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
      } finally {
        if (!disposed) {
          isReady = true;
        }
      }

      if (!isTauriEnvironment() || disposed) return;

      const subs = await Promise.all([
        listen<TrayOpenedPayload>('tray-menu://opened', (event) => {
          actionError = null;
          mainVisible = Boolean(event.payload?.mainVisible);
          minimizeToTray = Boolean(event.payload?.minimizeToTray);
          void refreshRuntimeState().then(() => syncPopupHeight());
        }),
        listen<string>('locops://theme-changed', (event) => {
          if (typeof event.payload === 'string') {
            void themeStore.applyTheme(event.payload, false, false);
          }
        }),
        listen<string>('locops://density-changed', (event) => {
          const mode: DensityMode = event.payload === 'compact' ? 'compact' : 'comfortable';
          densityStore.setDensity(mode, false);
          requestAnimationFrame(() => syncPopupHeight());
        }),
        listen<string>('locops://locale-changed', (event) => {
          if (typeof event.payload === 'string') {
            void localizationStore
              .switchLocale(event.payload, false)
              .then(() => requestAnimationFrame(() => syncPopupHeight()));
          }
        }),
        listen('locops://gateway-changed', () => {
          void Promise.all([gatewayService.refresh(), routeService.loadRoutes()]).then(() =>
            syncPopupHeight()
          );
        }),
        listen<boolean>('locops://tray-settings-changed', (event) => {
          minimizeToTray = Boolean(event.payload);
        }),
        listen<AppSettings>('locops://settings-updated', (event) => {
          if (!event.payload) return;
          const prevBinary = settingsService.settings.caddyBinaryPath;
          settingsService.applyExternalUpdate(event.payload);
          notificationService.hydrateFromAppSettings(event.payload, false);
          minimizeToTray = Boolean(event.payload.minimizeToTray);
          const nextDensity: DensityMode =
            event.payload.density === 'compact' ? 'compact' : 'comfortable';
          densityStore.setDensity(nextDensity, false);
          void themeStore.applyTheme(event.payload.themeId, false, false);
          void localizationStore
            .switchLocale(event.payload.locale, false)
            .then(() => requestAnimationFrame(() => syncPopupHeight()));
          if (prevBinary !== event.payload.caddyBinaryPath) {
            void gatewayService.refresh(event.payload.caddyBinaryPath ?? '');
          }
        }),
      ]);

      if (disposed) {
        subs.forEach((unlisten) => unlisten());
      } else {
        unlisteners.push(...subs);
      }
    })();

    return () => {
      disposed = true;
      window.clearTimeout(readyFallbackTimer);
      resizeObserver?.disconnect();
      window.removeEventListener('keydown', handleKeyDown);
      unlisteners.forEach((unlisten) => unlisten());
    };
  });
</script>

<div
  bind:this={popupRootEl}
  class={cn(
    'w-full bg-transparent transition-opacity duration-75',
    isReady ? 'opacity-100' : 'opacity-0'
  )}
>
  <div
    class="flex w-full flex-col overflow-hidden rounded-[12px] border border-border bg-surface p-2.5 text-foreground select-none"
  >
    <header class="flex items-center justify-between gap-2 pb-2">
      <div class="flex min-w-0 items-center gap-2">
        <img
          src={locopsLogo}
          alt=""
          class="size-6 shrink-0 rounded-[5px] object-contain"
          draggable="false"
        />
        <div class="min-w-0">
          <div class="truncate text-xs font-semibold leading-tight text-foreground">
            {t('tray.title')}
          </div>
          <div class="truncate font-mono text-[11px] tabular-nums text-muted-fg">
            {t('tray.routesSummary', { active: activeRoutesCount, total: totalRoutesCount })}
          </div>
        </div>
      </div>

      {#if !isInstalled}
        <Badge variant="warning" dot>{t('tray.statusNotInstalled')}</Badge>
      {:else if isRunning}
        <Badge variant="success" dot>{t('tray.statusRunning')}</Badge>
      {:else}
        <Badge variant="neutral" dot>{t('tray.statusStopped')}</Badge>
      {/if}
    </header>

    <div class="border-t border-border-subtle pt-2">
      <div class="flex items-center gap-1.5">
        {#if isRunning}
          <Button
            variant="outline"
            size="sm"
            class="flex-1 justify-center"
            disabled={!isInstalled || operatingAction !== null}
            loading={operatingAction === 'stop'}
            onclick={() => handleGatewayAction('stop')}
          >
            <Icon name="square" size={12} />
            <span>{t('tray.stopGateway')}</span>
          </Button>
          <Button
            variant="outline"
            size="sm"
            class="flex-1 justify-center"
            disabled={!isInstalled || operatingAction !== null}
            loading={operatingAction === 'restart'}
            onclick={() => handleGatewayAction('restart')}
          >
            <Icon name="refresh-cw" size={12} />
            <span>{t('tray.restartGateway')}</span>
          </Button>
        {:else if hasRegisteredService}
          <Button
            variant="soft"
            size="sm"
            class="w-full justify-center"
            disabled={!isInstalled || operatingAction !== null}
            loading={operatingAction === 'start'}
            onclick={() => handleGatewayAction('start')}
          >
            <Icon name="play" size={12} />
            <span>{t('tray.startGateway')}</span>
          </Button>
        {:else}
          <Button
            variant="outline"
            size="sm"
            class="w-full justify-center"
            onclick={() => handleNavigate('gateway')}
          >
            <Icon name="server" size={12} />
            <span>{t('tray.openGateway')}</span>
          </Button>
        {/if}
      </div>
      {#if actionError}
        <p class="mt-1 line-clamp-2 break-words text-[11px] leading-snug text-danger-fg">
          {actionError}
        </p>
      {/if}
    </div>

    <div class="my-1.5 border-t border-border-subtle"></div>

    <div class="flex flex-col gap-0.5">
      <button
        type="button"
        class="flex h-7.5 w-full items-center justify-between rounded-[var(--radius-sm)] px-2 text-xs font-medium text-foreground transition-colors hover:bg-surface-hover focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent"
        onclick={handleToggleMain}
      >
        <span class="flex items-center gap-2">
          <Icon name="eye" size={13} class="text-accent" />
          <span>{mainVisible ? t('tray.hideWindow') : t('tray.showWindow')}</span>
        </span>
        <Icon name="chevron-right" size={12} class="text-muted-fg" />
      </button>

      {#each navActions as item (item.view)}
        <button
          type="button"
          class="flex h-6.5 w-full items-center justify-between rounded-[var(--radius-sm)] px-2 text-xs text-secondary-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent"
          onclick={() => handleNavigate(item.view)}
        >
          <span class="flex items-center gap-2">
            <Icon name={item.icon} size={13} class="text-muted-fg" />
            <span>{t(item.labelKey)}</span>
          </span>
          <Icon name="chevron-right" size={11} class="text-muted-fg opacity-60" />
        </button>
      {/each}
    </div>

    <div class="mt-1.5 flex flex-col gap-1.5 border-t border-border-subtle pt-2">
      <div class="flex items-center justify-between px-1">
        <span class="truncate text-[11px] text-secondary-fg">{t('tray.minimizeToTray')}</span>
        <Switch
          size="sm"
          bind:checked={minimizeToTray}
          onchange={handleMinimizeToggle}
          ariaLabel={t('tray.minimizeToTray')}
        />
      </div>

      <button
        type="button"
        class="flex h-7 w-full items-center justify-center gap-1.5 rounded-[var(--radius-sm)] border border-danger-border/60 bg-danger-bg/60 px-2 text-xs font-medium text-danger-fg transition-colors hover:bg-danger-bg focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-danger-fg"
        onclick={handleQuit}
      >
        <Icon name="x" size={12} />
        <span>{t('tray.quit')}</span>
      </button>
    </div>
  </div>
</div>
