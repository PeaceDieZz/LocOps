<script lang="ts">
  import { onMount, type Component } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { Tooltip } from 'bits-ui';
  import TitleBar from './TitleBar.svelte';
  import Sidebar from './Sidebar.svelte';
  import { navigationStore, handleNavigationKey } from './navigation.svelte';
  import { densityStore, ToastContainer, cn } from '../ui';
  import { themeStore } from '../theme';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { windowState } from './windowState.svelte';
  import { isTauriEnvironment } from './window';
  import { trayService } from './trayService.svelte';
  import { gatewayService } from '../gateway/gatewayService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { firewallService } from '../firewall/firewallService.svelte';
  import { dockerService } from '../docker/dockerService.svelte';
  import { localizationStore, t } from '../i18n/localizationService.svelte';
  import type { NavigationView } from '../../types/navigation';
  import ProjectsView from '../../routes/ProjectsView.svelte';

  const LAZY_VIEW_LOADERS: Partial<Record<NavigationView, () => Promise<{ default: Component }>>> =
    {
      routes: () => import('../../routes/RoutesView.svelte'),
      gateway: () => import('../../routes/GatewayView.svelte'),
      ports: () => import('../../routes/PortsView.svelte'),
      docker: () => import('../../routes/DockerView.svelte'),
      settings: () => import('../../routes/SettingsView.svelte'),
    };

  let loadedViews = $state<Partial<Record<NavigationView, Component>>>({});
  const inFlightViews = new SvelteSet<NavigationView>();

  async function ensureViewLoaded(view: NavigationView): Promise<void> {
    if (view === 'projects' || loadedViews[view] || inFlightViews.has(view)) return;
    const loader = LAZY_VIEW_LOADERS[view];
    if (!loader) return;
    inFlightViews.add(view);
    try {
      const mod = await loader();
      loadedViews = { ...loadedViews, [view]: mod.default };
    } finally {
      inFlightViews.delete(view);
    }
  }

  const VALID_NAV_VIEWS: NavigationView[] = [
    'projects',
    'routes',
    'gateway',
    'ports',
    'docker',
    'settings',
  ];
  let lastSyncedTrayTooltip = '';

  function onKeyDown(event: KeyboardEvent): void {
    handleNavigationKey(event, (view) => {
      navigationStore.setView(view);
    });
  }

  $effect(() => {
    const view = navigationStore.currentView;
    void ensureViewLoaded(view);
    if (!isTauriEnvironment()) return;
    if (view === 'ports' || view === 'gateway') {
      void firewallService.init();
    } else if (view === 'docker') {
      void dockerService.init();
    }
  });

  $effect(() => {
    const discovery = gatewayService.discovery;
    const routes = routeService.routes;
    const _locale = localizationStore.locale;
    void _locale;

    if (!isTauriEnvironment()) return;

    const activeCount = routes.filter((r) => r.status === 'Active').length;
    const isRunning = discovery
      ? discovery.service_status === 'running' || discovery.process_running
      : false;
    const tooltip = isRunning
      ? t('tray.tooltipRunning', { active: activeCount })
      : t('tray.tooltipStopped', { active: activeCount });

    if (tooltip === lastSyncedTrayTooltip) return;
    lastSyncedTrayTooltip = tooltip;

    void trayService.updateStatus(tooltip, tooltip).catch((err) => {
      console.warn('Failed to update tray status tooltip:', err);
    });
  });

  onMount(() => {
    densityStore.applyToDOM();
    void themeStore.init();
    void notificationService.init();
    void gatewayService.init();
    if (isTauriEnvironment()) {
      void routeService.loadRoutes();
    }
    const unsubscribeWindow = windowState.subscribe();
    window.addEventListener('keydown', onKeyDown);

    let disposed = false;
    const unlisteners: Array<() => void> = [];

    if (isTauriEnvironment()) {
      void import('@tauri-apps/api/event')
        .then(async ({ listen }) => {
          const u1 = await listen<string>('tray://navigate', (event) => {
            const target = event.payload as NavigationView;
            if (VALID_NAV_VIEWS.includes(target)) {
              navigationStore.setView(target);
            }
          });
          const u2 = await listen('locops://gateway-changed', () => {
            void gatewayService.refresh();
            void routeService.loadRoutes();
          });
          const u3 = await listen<boolean>('locops://tray-settings-changed', (event) => {
            notificationService.syncMinimizeToTrayFromEvent(Boolean(event.payload));
          });
          const u4 = await listen<{
            syncedPorts: number[];
            action?: string | null;
            removed: boolean;
            warning?: string | null;
          }>('locops://firewall-sync-notice', (event) => {
            const payload = event.payload;
            if (!payload) return;
            if (payload.syncedPorts && payload.syncedPorts.length > 0) {
              void firewallService.refresh();
            }
            if (payload.warning) {
              notificationService.warning(
                t('routes.toast.firewallSyncWarning', { reason: payload.warning })
              );
            } else if (payload.removed && payload.syncedPorts.length > 0) {
              notificationService.info(
                t('routes.toast.firewallPortsRemoved', {
                  ports: payload.syncedPorts.join(', '),
                })
              );
            } else if (payload.syncedPorts.length > 0) {
              const actionLabel =
                payload.action === 'Allow'
                  ? t('firewall.action.allow')
                  : t('firewall.action.block');
              notificationService.info(
                t('routes.toast.firewallPortsSynced', {
                  ports: payload.syncedPorts.join(', '),
                  action: actionLabel,
                })
              );
            }
          });

          if (disposed) {
            u1();
            u2();
            u3();
            u4();
          } else {
            unlisteners.push(u1, u2, u3, u4);
          }
        })
        .catch((err) => {
          console.warn('Failed to subscribe Shell tray/gateway events:', err);
        });
    }

    return () => {
      disposed = true;
      for (const unlisten of unlisteners) {
        unlisten();
      }
      unsubscribeWindow();
      window.removeEventListener('keydown', onKeyDown);
    };
  });
</script>

<Tooltip.Provider delayDuration={220}>
  <div
    class={cn(
      'flex h-screen w-screen flex-col overflow-hidden bg-background text-foreground box-border',
      windowState.isMaximized ? 'rounded-none border-0' : 'rounded-xl border border-border-subtle'
    )}
  >
    <TitleBar />
    <div class="flex min-h-0 flex-1 overflow-hidden">
      <Sidebar />
      <main class="min-w-0 flex-1 overflow-hidden bg-background" id="main-content">
        {#if navigationStore.currentView === 'projects'}
          <ProjectsView />
        {:else if loadedViews[navigationStore.currentView]}
          {@const ActiveLazyView = loadedViews[navigationStore.currentView]}
          {#if ActiveLazyView}
            <ActiveLazyView />
          {/if}
        {/if}
      </main>
    </div>
    <ToastContainer />
  </div>
</Tooltip.Provider>

<style>
  :global(:root) {
    /* Legacy aliases for backwards compatibility */
    --border-color: var(--border-default);
    --text-primary: var(--fg-primary);
    --text-muted: var(--fg-muted);
    --accent: var(--accent-primary);
  }
</style>
