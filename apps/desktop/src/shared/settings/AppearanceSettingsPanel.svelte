<script lang="ts">
  import { onMount } from 'svelte';
  import { t, formatPackDiagnostic, localizationStore } from '../i18n/localizationService.svelte';
  import { Badge, Button, Icon, RadioGroup, SearchInput, Tabs, densityStore, cn } from '../ui';
  import { themeStore, DEFAULT_THEME_ID, resolveThemeDescription } from '../theme';
  import { notificationService } from '../notifications/notificationService.svelte';
  import type { DensityMode } from '../../types/tokens';

  let isRefreshingThemes = $state(false);
  let themeTemplateNotice = $state<string | null>(null);
  let themeSearchQuery = $state('');
  let themeModeFilter = $state<'all' | 'dark' | 'light'>('all');

  const modeFilterItems = $derived([
    { id: 'all', label: t('common.all') },
    { id: 'dark', label: t('settings.theme.modeDark') },
    { id: 'light', label: t('settings.theme.modeLight') },
  ]);

  const filteredThemes = $derived(
    themeStore.catalog.themes.filter((item) => {
      if (themeModeFilter !== 'all' && item.mode !== themeModeFilter) {
        return false;
      }
      if (!themeSearchQuery.trim()) return true;
      const q = themeSearchQuery.toLowerCase();
      const desc = resolveThemeDescription(item, localizationStore.locale, (k) => t(k));
      return (
        item.name.toLowerCase().includes(q) ||
        desc.toLowerCase().includes(q) ||
        (item.author && item.author.toLowerCase().includes(q))
      );
    })
  );

  const densityOptions = $derived([
    {
      value: 'comfortable',
      label: t('settings.density.comfortable'),
      description: t('settings.density.comfortableDesc'),
    },
    {
      value: 'compact',
      label: t('settings.density.compact'),
      description: t('settings.density.compactDesc'),
    },
  ]);

  async function handleRefreshThemes(): Promise<void> {
    isRefreshingThemes = true;
    try {
      await themeStore.loadCatalog();
    } finally {
      isRefreshingThemes = false;
    }
  }

  async function handleOpenThemesFolder(): Promise<void> {
    try {
      await themeStore.openThemesFolder();
    } catch (e) {
      console.error('Failed to open themes folder:', e);
    }
  }

  async function handleExportThemeTemplate(): Promise<void> {
    try {
      const template = await themeStore.getTemplate();
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(template);
        themeTemplateNotice = t('settings.theme.copied');
      } else {
        themeTemplateNotice = t('certificates.copied');
      }
    } catch {
      themeTemplateNotice = t('settings.locales.copyFailed');
    }
    setTimeout(() => {
      themeTemplateNotice = null;
    }, 4000);
  }

  async function handleDownloadThemeTemplate(): Promise<void> {
    try {
      const savedPath = await themeStore.saveTemplateToFile();
      if (!savedPath) return;
      themeTemplateNotice = t('settings.theme.downloaded');
      notificationService.success(t('settings.theme.downloaded'), savedPath);
    } catch {
      themeTemplateNotice = t('settings.theme.saveFailed');
      notificationService.error(t('settings.theme.saveFailed'));
    }
    setTimeout(() => {
      themeTemplateNotice = null;
    }, 4000);
  }

  onMount(() => {
    void themeStore.loadCatalog();
  });
</script>

<div class="flex flex-col gap-6">
  <!-- Interface Density (Top Section) -->
  <section class="flex flex-col gap-3 border-b border-border-subtle pb-6">
    <div>
      <h3 class="m-0 text-sm font-semibold text-foreground">{t('settings.density.title')}</h3>
      <p class="m-0 mt-0.5 text-[13px] text-muted-fg">{t('settings.density.description')}</p>
    </div>

    <RadioGroup
      variant="cards"
      indicator="bar"
      items={densityOptions}
      value={densityStore.mode}
      ariaLabel={t('settings.density.title')}
      testId="density-selector"
      onchange={(next) => densityStore.setDensity(next as DensityMode)}
    />
  </section>

  <!-- Theme Gallery -->
  <section class="flex flex-col gap-4">
    <div class="flex flex-col gap-1">
      <div class="flex flex-wrap items-center gap-2">
        <h3 class="m-0 text-sm font-semibold text-foreground">{t('settings.theme.title')}</h3>
        <Badge variant="neutral" size="sm" pill>
          {t('settings.theme.count', { count: themeStore.catalog.themes.length })}
        </Badge>
      </div>
      <p class="m-0 text-[13px] text-muted-fg">{t('settings.theme.description')}</p>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onclick={handleRefreshThemes}
          disabled={isRefreshingThemes}
          testId="refresh-themes-btn"
        >
          <Icon name="refresh-cw" size={13} class={cn(isRefreshingThemes && 'animate-spin')} />
          <span>{t('settings.theme.refresh')}</span>
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onclick={handleOpenThemesFolder}
          testId="open-themes-folder-btn"
        >
          <Icon name="folder" size={13} />
          <span>{t('settings.theme.openFolder')}</span>
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onclick={handleExportThemeTemplate}
          testId="export-theme-template-btn"
        >
          <Icon name="copy" size={13} />
          <span>{t('settings.theme.exportTemplate')}</span>
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onclick={handleDownloadThemeTemplate}
          testId="download-theme-template-btn"
        >
          <Icon name="download" size={13} />
          <span>{t('settings.theme.downloadTemplate')}</span>
        </Button>
        {#if themeStore.activeThemeId !== DEFAULT_THEME_ID}
          <Button
            variant="ghost"
            size="sm"
            onclick={() => void themeStore.resetToDefault()}
            testId="reset-theme-btn"
          >
            {t('settings.theme.reset')}
          </Button>
        {/if}
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Tabs
          variant="segmented"
          size="sm"
          items={modeFilterItems}
          activeId={themeModeFilter}
          onchange={(next) => {
            themeModeFilter = next as 'all' | 'dark' | 'light';
          }}
        />
        <SearchInput
          size="sm"
          bind:value={themeSearchQuery}
          placeholder={t('settings.theme.searchPlaceholder')}
        />
      </div>
    </div>

    {#if themeTemplateNotice}
      <div
        role="status"
        class="inline-flex w-fit items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg px-3 py-1.5 text-xs font-medium text-info-fg"
      >
        <Icon name="info" size={13} />
        <span>{themeTemplateNotice}</span>
      </div>
    {/if}

    <div
      class="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3"
      role="radiogroup"
      aria-label={t('settings.theme.title')}
    >
      {#each filteredThemes as item (item.id)}
        {@const isActive = themeStore.activeThemeId === item.id}
        {@const isPreviewing = themeStore.previewThemeId === item.id}
        {@const displayDesc = resolveThemeDescription(item, localizationStore.locale, (k) => t(k))}
        <div
          role="radio"
          aria-checked={isActive}
          tabindex="0"
          data-theme-card
          onmouseenter={() => themeStore.schedulePreviewTheme(item.id)}
          onmouseleave={() => themeStore.scheduleCancelPreview()}
          onclick={() => void themeStore.applyTheme(item.id)}
          onkeydown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              void themeStore.applyTheme(item.id);
            }
          }}
          data-testid={`theme-card-${item.id}`}
          class={cn(
            'group flex cursor-pointer flex-col gap-3 rounded-[var(--radius-md)] border p-3.5 transition-[border-color,background-color,box-shadow] duration-150',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            isActive
              ? 'border-accent bg-accent-subtle/35 ring-1 ring-accent'
              : 'border-border-subtle bg-surface hover:border-border hover:bg-surface-hover'
          )}
        >
          <!-- Mini Workbench Preview -->
          <div
            class="flex h-16 w-full overflow-hidden rounded-[var(--radius-sm)] border"
            style:background-color={item.preview.canvas}
            style:border-color={item.preview.surface_elevated}
            aria-hidden="true"
          >
            <div
              class="flex w-10 shrink-0 flex-col gap-1.5 border-r p-2"
              style:background-color={item.preview.canvas}
              style:border-color={item.preview.surface_elevated}
            >
              <span class="h-1.5 w-full rounded-full" style:background-color={item.preview.accent}
              ></span>
              <span
                class="h-1 w-4/5 rounded-full opacity-45"
                style:background-color={item.preview.text}
              ></span>
              <span
                class="h-1 w-3/5 rounded-full opacity-30"
                style:background-color={item.preview.text}
              ></span>
            </div>
            <div
              class="flex flex-1 flex-col justify-between p-2"
              style:background-color={item.preview.surface}
            >
              <div class="flex items-center justify-between gap-1">
                <span
                  class="h-1.5 w-14 rounded-full opacity-80"
                  style:background-color={item.preview.text}
                ></span>
                <div class="flex items-center gap-1">
                  <span
                    class="size-1.5 rounded-full"
                    style:background-color={item.preview.status_success}
                  ></span>
                  <span
                    class="size-1.5 rounded-full"
                    style:background-color={item.preview.status_warning}
                  ></span>
                  <span
                    class="size-1.5 rounded-full"
                    style:background-color={item.preview.status_danger}
                  ></span>
                </div>
              </div>
              <div
                class="flex items-center justify-between rounded-[3px] px-1.5 py-1"
                style:background-color={item.preview.surface_elevated}
              >
                <span
                  class="h-1 w-10 rounded-full opacity-55"
                  style:background-color={item.preview.text}
                ></span>
                <span class="h-1.5 w-5 rounded-[2px]" style:background-color={item.preview.accent}
                ></span>
              </div>
            </div>
          </div>

          <!-- Header -->
          <div class="flex items-start justify-between gap-2">
            <div class="flex min-w-0 flex-col gap-0.5">
              <span class="truncate text-[13px] font-semibold text-foreground">{item.name}</span>
              {#if displayDesc}
                <p class="m-0 text-xs leading-snug text-muted-fg">
                  {displayDesc}
                </p>
              {/if}
            </div>
            <div class="flex shrink-0 items-center gap-1">
              <Badge variant="neutral" size="sm">
                {item.mode === 'light'
                  ? t('settings.theme.modeLight')
                  : t('settings.theme.modeDark')}
              </Badge>
              {#if !item.is_builtin}
                <Badge variant="info" size="sm">{t('settings.theme.custom')}</Badge>
              {/if}
            </div>
          </div>

          <!-- Footer Status -->
          <div
            class="mt-auto flex items-center justify-between border-t border-border-subtle/70 pt-2 text-xs"
          >
            <span class="font-mono text-[11px] text-muted-fg">{item.id}</span>
            {#if isActive}
              <span
                class="inline-flex items-center gap-1 font-semibold text-accent"
                data-testid={`theme-active-${item.id}`}
              >
                <Icon name="check" size={12} />
                <span>{t('settings.theme.active')}</span>
              </span>
            {:else if isPreviewing}
              <span class="font-medium text-info-fg">{t('settings.theme.preview')}</span>
            {:else}
              <span class="text-muted-fg group-hover:text-foreground">
                {t('settings.theme.apply')}
              </span>
            {/if}
          </div>
        </div>
      {/each}
    </div>

    {#if themeStore.catalog.diagnostics.length > 0}
      <div
        role="alert"
        class="rounded-[var(--radius-md)] border border-danger-border bg-danger-bg p-3.5 text-xs text-danger-fg"
      >
        <h4 class="m-0 mb-1 text-xs font-semibold">{t('settings.theme.diagnosticsTitle')}</h4>
        <p class="m-0 mb-2 text-secondary-fg">{t('settings.theme.diagnosticsDesc')}</p>
        <ul class="m-0 flex list-disc flex-col gap-1 pl-4">
          {#each themeStore.catalog.diagnostics as diag (diag.file_name)}
            <li>
              <span class="font-mono font-semibold">{diag.file_name}:</span>
              [{diag.error_code}] {formatPackDiagnostic(diag.error_code, diag.message)}
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  </section>
</div>
