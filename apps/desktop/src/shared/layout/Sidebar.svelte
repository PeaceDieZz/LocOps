<script lang="ts">
  import type { NavigationView, NavigationItem, SettingsTab } from '../../types/navigation';
  import { navigationStore } from './navigation.svelte';
  import { gatewayService } from '../gateway/gatewayService.svelte';
  import { t } from '../i18n/localizationService.svelte';
  import { Icon, cn } from '../ui';

  const primaryNavItems: NavigationItem[] = [
    {
      id: 'projects',
      labelKey: 'nav.projects',
      shortcutHint: 'Alt+1',
      icon: 'folder',
    },
    {
      id: 'routes',
      labelKey: 'nav.routes',
      shortcutHint: 'Alt+2',
      icon: 'git-merge',
    },
    {
      id: 'gateway',
      labelKey: 'nav.gateway',
      shortcutHint: 'Alt+3',
      icon: 'shield',
    },
    {
      id: 'ports',
      labelKey: 'nav.ports',
      shortcutHint: 'Alt+4',
      icon: 'network',
    },
    {
      id: 'docker',
      labelKey: 'nav.docker',
      shortcutHint: 'Alt+5',
      icon: 'container',
    },
  ];

  const NAV_ORDER: NavigationView[] = [
    'projects',
    'routes',
    'gateway',
    'ports',
    'docker',
    'settings',
  ];

  const settingsSubItems: Array<{ id: SettingsTab; labelKey: string }> = [
    { id: 'appearance', labelKey: 'settings.tab.appearance' },
    { id: 'localization', labelKey: 'settings.tab.localization' },
    { id: 'system', labelKey: 'settings.tab.system' },
    { id: 'storage', labelKey: 'settings.tab.storage' },
    { id: 'diagnostics', labelKey: 'settings.tab.diagnostics' },
  ];

  function selectTab(view: NavigationView): void {
    navigationStore.setView(view);
  }

  function selectSettingsSub(tab: SettingsTab): void {
    navigationStore.setSettingsTab(tab);
  }

  function handleNavKeyDown(e: KeyboardEvent, current: NavigationView): void {
    const idx = NAV_ORDER.indexOf(current);
    if (idx === -1) return;
    let nextIdx: number | null = null;
    if (e.key === 'ArrowDown') {
      nextIdx = (idx + 1) % NAV_ORDER.length;
    } else if (e.key === 'ArrowUp') {
      nextIdx = (idx - 1 + NAV_ORDER.length) % NAV_ORDER.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = NAV_ORDER.length - 1;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    const targetId = NAV_ORDER[nextIdx]!;
    navigationStore.setView(targetId);
    queueMicrotask(() => {
      document.getElementById(`tab-${targetId}`)?.focus();
    });
  }

  const isSettingsActive = $derived(navigationStore.currentView === 'settings');

  const gatewayStatus = $derived.by(() => {
    const d = gatewayService.discovery;
    if (!d && gatewayService.isLoading) {
      return { state: 'checking' as const, label: t('common.checking') };
    }
    if (d && (d.service_status === 'running' || d.process_running)) {
      return { state: 'running' as const, label: t('gateway.activeTitle') };
    }
    if (d && !d.is_installed) {
      return { state: 'missing' as const, label: t('gateway.notInstalledTitle') };
    }
    return { state: 'stopped' as const, label: t('gateway.stoppedTitle') };
  });
</script>

<nav
  class="flex w-[228px] shrink-0 flex-col justify-between border-r border-border-subtle bg-canvas select-none"
  aria-label={t('app.title')}
>
  <div class="flex flex-1 flex-col gap-4 overflow-y-auto px-2.5 py-3">
    <!-- Workspace Category -->
    <div class="flex flex-col gap-1">
      <span class="px-2.5 pb-1 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
        {t('nav.workspace')}
      </span>
      <div class="flex flex-col gap-0.5" role="tablist" aria-orientation="vertical">
        {#each primaryNavItems as item (item.id)}
          {@const isActive = navigationStore.currentView === item.id}
          <button
            type="button"
            role="tab"
            id="tab-{item.id}"
            aria-selected={isActive}
            aria-controls="panel-{item.id}"
            tabindex={isActive ? 0 : -1}
            onclick={() => selectTab(item.id)}
            onkeydown={(e) => handleNavKeyDown(e, item.id)}
            data-testid="nav-{item.id}"
            class={cn(
              'group relative flex h-[calc(var(--spacing)*8.5)] w-full items-center gap-2.5 rounded-[var(--radius-sm)] border px-2.5 text-left text-[13px] font-medium transition-colors duration-150',
              'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
              isActive
                ? 'border-border-subtle bg-surface text-foreground shadow-2xs before:absolute before:top-1.5 before:bottom-1.5 before:left-0 before:w-0.5 before:rounded-r before:bg-accent'
                : 'border-transparent bg-transparent text-secondary-fg hover:bg-surface/60 hover:text-foreground'
            )}
          >
            <Icon
              name={item.icon}
              size={15}
              strokeWidth={isActive ? 2.1 : 1.75}
              class={cn(
                'shrink-0 transition-colors',
                isActive ? 'text-accent' : 'text-muted-fg group-hover:text-secondary-fg'
              )}
            />
            <span class="min-w-0 flex-1 truncate">{t(item.labelKey)}</span>
            <kbd
              class="rounded-[4px] border border-border-subtle/80 bg-background/70 px-1 py-0.5 font-mono text-[10px] leading-none text-muted-fg opacity-70 transition-opacity group-hover:opacity-100"
            >
              {item.shortcutHint}
            </kbd>
          </button>
        {/each}
      </div>
    </div>

    <!-- Configuration Category -->
    <div class="flex flex-col gap-1">
      <span class="px-2.5 pb-1 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
        {t('nav.configuration')}
      </span>
      <div class="flex flex-col gap-0.5" role="tablist" aria-orientation="vertical">
        <button
          type="button"
          role="tab"
          id="tab-settings"
          aria-selected={isSettingsActive}
          aria-controls="panel-settings"
          tabindex={isSettingsActive ? 0 : -1}
          onclick={() => selectTab('settings')}
          onkeydown={(e) => handleNavKeyDown(e, 'settings')}
          data-testid="nav-settings"
          class={cn(
            'group relative flex h-[calc(var(--spacing)*8.5)] w-full items-center gap-2.5 rounded-[var(--radius-sm)] border px-2.5 text-left text-[13px] font-medium transition-colors duration-150',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            isSettingsActive
              ? 'border-border-subtle bg-surface text-foreground shadow-2xs before:absolute before:top-1.5 before:bottom-1.5 before:left-0 before:w-0.5 before:rounded-r before:bg-accent'
              : 'border-transparent bg-transparent text-secondary-fg hover:bg-surface/60 hover:text-foreground'
          )}
        >
          <Icon
            name="settings"
            size={15}
            strokeWidth={isSettingsActive ? 2.1 : 1.75}
            class={cn(
              'shrink-0 transition-colors',
              isSettingsActive ? 'text-accent' : 'text-muted-fg group-hover:text-secondary-fg'
            )}
          />
          <span class="min-w-0 flex-1 truncate">{t('nav.settings')}</span>
          <kbd
            class="rounded-[4px] border border-border-subtle/80 bg-background/70 px-1 py-0.5 font-mono text-[10px] leading-none text-muted-fg opacity-70 transition-opacity group-hover:opacity-100"
          >
            Alt+6
          </kbd>
        </button>

        {#if isSettingsActive}
          <div class="mt-0.5 ml-4 flex flex-col gap-0.5 border-l border-border-subtle pl-2.5">
            {#each settingsSubItems as subItem (subItem.id)}
              {@const isSubActive = navigationStore.settingsTab === subItem.id}
              <button
                type="button"
                onclick={() => selectSettingsSub(subItem.id)}
                data-testid={`settings-sub-${subItem.id}`}
                class={cn(
                  'flex h-7 w-full items-center gap-2 rounded-[var(--radius-xs)] px-2 text-left text-xs transition-colors',
                  'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  isSubActive
                    ? 'bg-surface-hover/80 font-semibold text-foreground'
                    : 'font-medium text-muted-fg hover:bg-surface/50 hover:text-secondary-fg'
                )}
              >
                <span
                  class={cn(
                    'size-1.5 shrink-0 rounded-full transition-colors',
                    isSubActive ? 'bg-accent' : 'bg-border'
                  )}
                ></span>
                <span class="truncate">{t(subItem.labelKey)}</span>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    </div>
  </div>

  <!-- Gateway Quick Status Footer -->
  <div class="border-t border-border-subtle p-2.5">
    <button
      type="button"
      onclick={() => navigationStore.setView('gateway')}
      aria-label={t('gateway.dashboardTitle')}
      data-testid="sidebar-gateway-status"
      class="group flex w-full items-center gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface/80 px-2.5 py-2 text-left transition-colors hover:border-border hover:bg-surface-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <span class="relative flex size-2.5 shrink-0 items-center justify-center">
        {#if gatewayStatus.state === 'running'}
          <span
            class="absolute inline-flex size-full animate-ping rounded-full bg-success-fg opacity-45"
          ></span>
        {/if}
        <span
          class={cn(
            'relative inline-flex size-2 rounded-full',
            gatewayStatus.state === 'running' && 'bg-success-fg',
            gatewayStatus.state === 'stopped' && 'bg-danger-fg',
            gatewayStatus.state === 'missing' && 'bg-warning-fg',
            gatewayStatus.state === 'checking' && 'bg-info-fg'
          )}
        ></span>
      </span>

      <div class="flex min-w-0 flex-1 flex-col">
        <span class="truncate text-xs font-semibold leading-tight text-foreground">
          {gatewayStatus.label}
        </span>
        <span class="font-mono text-[10px] leading-tight text-muted-fg">HTTP 80 · 443</span>
      </div>

      <Icon
        name="chevron-right"
        size={14}
        class="shrink-0 text-muted-fg transition-transform group-hover:translate-x-0.5 group-hover:text-foreground"
      />
    </button>
  </div>
</nav>
