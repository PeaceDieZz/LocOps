<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { localizationStore, t, formatPackDiagnostic } from '../i18n/localizationService.svelte';
  import LocaleFlag from '../i18n/LocaleFlag.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { Badge, Button, Icon, cn } from '../ui';

  let templateNotice = $state<string | null>(null);
  let isRefreshingLocales = $state(false);

  async function handleRefreshLocales(): Promise<void> {
    isRefreshingLocales = true;
    try {
      await localizationStore.loadCatalog();
    } finally {
      isRefreshingLocales = false;
    }
  }

  async function handleOpenLocalesFolder(): Promise<void> {
    try {
      await invoke('locale_open_folder');
    } catch (e) {
      console.error('Failed to open locales folder:', e);
    }
  }

  async function handleExportTemplate(): Promise<void> {
    try {
      const template = await localizationStore.getTemplate();
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(template);
        templateNotice = t('settings.locales.copied');
      } else {
        templateNotice = t('settings.locales.copyFailed');
      }
    } catch {
      templateNotice = t('settings.locales.copyFailed');
    }
    setTimeout(() => {
      templateNotice = null;
    }, 4000);
  }

  async function handleDownloadTemplate(): Promise<void> {
    try {
      const savedPath = await localizationStore.saveTemplateToFile();
      if (!savedPath) return;
      templateNotice = t('settings.locales.downloaded');
      notificationService.success(t('settings.locales.downloaded'), savedPath);
    } catch {
      templateNotice = t('settings.locales.saveFailed');
      notificationService.error(t('settings.locales.saveFailed'));
    }
    setTimeout(() => {
      templateNotice = null;
    }, 4000);
  }

  onMount(() => {
    void localizationStore.loadCatalog();
  });
</script>

<section class="flex flex-col gap-4">
  <div class="flex flex-wrap items-center gap-2">
    <Button
      variant="secondary"
      size="sm"
      onclick={handleRefreshLocales}
      disabled={isRefreshingLocales}
      testId="refresh-locales-btn"
    >
      <Icon name="refresh-cw" size={13} class={cn(isRefreshingLocales && 'animate-spin')} />
      <span>{t('settings.locales.refresh')}</span>
    </Button>
    <Button
      variant="secondary"
      size="sm"
      onclick={handleOpenLocalesFolder}
      testId="open-locales-folder-btn"
    >
      <Icon name="folder" size={13} />
      <span>{t('settings.locales.openFolder')}</span>
    </Button>
    <Button
      variant="secondary"
      size="sm"
      onclick={handleExportTemplate}
      testId="export-template-btn"
    >
      <Icon name="copy" size={13} />
      <span>{t('settings.locales.exportTemplate')}</span>
    </Button>
    <Button
      variant="secondary"
      size="sm"
      onclick={handleDownloadTemplate}
      testId="download-locale-template-btn"
    >
      <Icon name="download" size={13} />
      <span>{t('settings.locales.downloadTemplate')}</span>
    </Button>
  </div>

  {#if templateNotice}
    <div
      role="status"
      class="inline-flex w-fit items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg px-3 py-1.5 text-xs font-medium text-info-fg"
    >
      <Icon name="info" size={13} />
      <span>{templateNotice}</span>
    </div>
  {/if}

  <div
    class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface"
  >
    {#each localizationStore.catalog.locales as loc (loc.tag)}
      {@const isSelected = localizationStore.locale === loc.tag}
      <button
        type="button"
        onclick={() => void localizationStore.switchLocale(loc.tag)}
        data-testid={`lang-option-${loc.tag}`}
        class={cn(
          'flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          isSelected ? 'bg-accent-subtle/35' : 'hover:bg-surface-hover/60'
        )}
      >
        <div class="flex min-w-0 items-center gap-2.5">
          <span
            class={cn(
              'flex size-4 shrink-0 items-center justify-center rounded-full border',
              isSelected
                ? 'border-accent bg-accent text-accent-fg'
                : 'border-border bg-background text-transparent'
            )}
          >
            <Icon name="check" size={10} strokeWidth={3} />
          </span>
          <LocaleFlag flag={loc.flag} tag={loc.tag} size="md" />
          <span class="text-[13px] font-semibold text-foreground">{loc.native_name}</span>
          <code class="font-mono text-xs text-muted-fg">({loc.tag})</code>
        </div>

        <div class="flex shrink-0 items-center gap-1.5">
          {#if !loc.is_builtin}
            <Badge variant="info" size="sm">{t('settings.locales.user')}</Badge>
            {#if loc.completeness_pct < 100}
              <Badge variant="warning" size="sm">{loc.completeness_pct}%</Badge>
            {/if}
          {:else}
            <Badge variant="neutral" size="sm">{t('settings.locales.builtin')}</Badge>
          {/if}
        </div>
      </button>
    {/each}
  </div>

  {#if localizationStore.catalog.diagnostics.length > 0}
    <div
      role="alert"
      class="rounded-[var(--radius-md)] border border-danger-border bg-danger-bg p-3.5 text-xs text-danger-fg"
    >
      <h4 class="m-0 mb-1 text-xs font-semibold">{t('settings.locales.diagnosticsTitle')}</h4>
      <p class="m-0 mb-2 text-secondary-fg">{t('settings.locales.diagnosticsDesc')}</p>
      <ul class="m-0 flex list-disc flex-col gap-1 pl-4">
        {#each localizationStore.catalog.diagnostics as diag (diag.file_name)}
          <li>
            <span class="font-mono font-semibold">{diag.file_name}:</span>
            {formatPackDiagnostic(diag.error_code, diag.message)}
          </li>
        {/each}
      </ul>
    </div>
  {/if}
</section>
