<script lang="ts">
  import { onMount } from 'svelte';
  import { DropdownMenu as BitsDropdownMenu } from 'bits-ui';
  import { minimizeWindow, toggleMaximizeWindow, closeWindow } from './window';
  import { windowState } from './windowState.svelte';
  import { navigationStore } from './navigation.svelte';
  import { localizationStore, t } from '../i18n/localizationService.svelte';
  import LocaleFlag from '../i18n/LocaleFlag.svelte';
  import { Badge, Icon, Tooltip } from '../ui';
  import { cn } from '../ui/utils';
  import locopsLogo from '../../assets/locops-logo.png';

  const activeViewLabelKey = $derived(`nav.${navigationStore.currentView}`);
  const activeLocaleEntry = $derived(
    localizationStore.catalog.locales.find((l) => l.tag === localizationStore.locale)
  );

  async function handleMinimize(): Promise<void> {
    await minimizeWindow();
  }

  async function handleToggleMaximize(): Promise<void> {
    await toggleMaximizeWindow();
    await windowState.refresh();
  }

  async function handleClose(): Promise<void> {
    await closeWindow();
  }

  onMount(() => {
    return windowState.subscribe();
  });
</script>

<header
  class="flex h-[38px] shrink-0 items-center justify-between border-b border-border-subtle bg-canvas px-3 select-none"
>
  <div class="flex min-w-0 items-center gap-2" data-tauri-drag-region="deep">
    <img
      src={locopsLogo}
      alt=""
      class="size-5 shrink-0 rounded-[4px] object-contain"
      draggable="false"
    />
    <span class="text-[13px] font-semibold tracking-tight text-foreground">
      {t('app.title')}
    </span>
    <span class="text-xs text-muted-fg/60" aria-hidden="true">/</span>
    <span class="truncate text-xs font-medium text-secondary-fg">
      {t(activeViewLabelKey)}
    </span>
    <span
      class="ml-0.5 rounded-[4px] border border-border-subtle bg-surface px-1.5 py-0.5 font-mono text-[10px] font-medium leading-none text-muted-fg"
      data-testid="titlebar-version-badge"
    >
      v{__APP_VERSION__}
    </span>
  </div>

  <div class="h-full flex-1" data-tauri-drag-region="deep"></div>

  <div class="flex items-center gap-2" data-tauri-drag-region="false">
    <BitsDropdownMenu.Root>
      <Tooltip text={t('settings.lang')} position="bottom">
        <BitsDropdownMenu.Trigger
          type="button"
          class="inline-flex h-6 items-center gap-1.5 rounded-[var(--radius-xs)] border border-border-subtle bg-surface px-2 font-mono text-[11px] font-semibold text-secondary-fg transition-colors hover:border-border hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          aria-label={t('settings.lang')}
          data-testid="titlebar-locale-switcher"
          data-tauri-drag-region="false"
        >
          <LocaleFlag flag={activeLocaleEntry?.flag} tag={localizationStore.locale} size="sm" />
          <span>{localizationStore.locale.substring(0, 2).toUpperCase()}</span>
          <Icon name="chevron-down" size={10} class="text-muted-fg" />
        </BitsDropdownMenu.Trigger>
      </Tooltip>

      <BitsDropdownMenu.Portal>
        <BitsDropdownMenu.Content
          align="end"
          sideOffset={6}
          class="z-[1200] min-w-[216px] max-w-[270px] overflow-hidden rounded-[var(--radius-md)] border border-border bg-elevated p-1 text-foreground shadow-[var(--shadow-lg)] outline-none"
        >
          {#each localizationStore.catalog.locales as loc (loc.tag)}
            {@const isSelected = localizationStore.locale === loc.tag}
            <BitsDropdownMenu.Item
              onSelect={() => {
                void localizationStore.switchLocale(loc.tag);
              }}
              data-testid={`titlebar-locale-option-${loc.tag}`}
              class={cn(
                'flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[var(--radius-xs)] px-2.5 py-1.5 text-left text-xs outline-none transition-colors',
                'data-[highlighted]:bg-surface-hover',
                isSelected ? 'bg-accent-subtle/40 text-foreground' : 'text-secondary-fg'
              )}
            >
              <span class="flex min-w-0 items-center gap-2">
                <LocaleFlag flag={loc.flag} tag={loc.tag} size="md" />
                <span class="truncate font-medium text-foreground">{loc.native_name}</span>
                <span class="shrink-0 font-mono text-[10px] text-muted-fg">{loc.tag}</span>
              </span>
              <span class="flex shrink-0 items-center gap-1.5">
                {#if !loc.is_builtin && loc.completeness_pct < 100}
                  <Badge variant="warning" size="sm">{loc.completeness_pct}%</Badge>
                {/if}
                {#if isSelected}
                  <Icon name="check" size={12} class="text-accent" />
                {/if}
              </span>
            </BitsDropdownMenu.Item>
          {/each}
        </BitsDropdownMenu.Content>
      </BitsDropdownMenu.Portal>
    </BitsDropdownMenu.Root>

    <div class="flex items-center gap-0.5" data-tauri-drag-region="false">
      <Tooltip text={t('titlebar.minimize')} position="bottom">
        <button
          type="button"
          class="inline-flex size-7 items-center justify-center rounded-[var(--radius-xs)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          onclick={handleMinimize}
          aria-label={t('titlebar.minimize')}
          data-testid="window-minimize"
          data-tauri-drag-region="false"
        >
          <Icon name="minus" size={13} />
        </button>
      </Tooltip>

      <Tooltip
        text={windowState.isMaximized ? t('titlebar.restore') : t('titlebar.maximize')}
        position="bottom"
      >
        <button
          type="button"
          class="inline-flex size-7 items-center justify-center rounded-[var(--radius-xs)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          onclick={handleToggleMaximize}
          aria-label={windowState.isMaximized ? t('titlebar.restore') : t('titlebar.maximize')}
          data-testid="window-maximize"
          data-tauri-drag-region="false"
        >
          {#if windowState.isMaximized}
            <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true">
              <path
                d="M3 1h8v8H9v2H1V3h2V1zm1 1.2v1h5v5h1.2V2.2H4zM2.2 4.2v5.6h5.6V4.2H2.2z"
                fill="currentColor"
              ></path>
            </svg>
          {:else}
            <Icon name="square" size={11} />
          {/if}
        </button>
      </Tooltip>

      <Tooltip text={t('titlebar.close')} position="bottom">
        <button
          type="button"
          class="inline-flex size-7 items-center justify-center rounded-[var(--radius-xs)] text-muted-fg transition-colors hover:bg-danger-bg hover:text-danger-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          onclick={handleClose}
          aria-label={t('titlebar.close')}
          data-testid="window-close"
          data-tauri-drag-region="false"
        >
          <Icon name="x" size={13} />
        </button>
      </Tooltip>
    </div>
  </div>
</header>
