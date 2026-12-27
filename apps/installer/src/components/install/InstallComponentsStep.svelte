<script lang="ts">
  import { formatMessage } from '../../i18n/messages';
  import type { InstallerLocale, InstallScope } from '../../types/installer';

  interface Props {
    locale: InstallerLocale;
    scope: InstallScope;
    installDir: string;
    payloadCaddyVersion: string | null;
    installCaddy?: boolean;
    installCaddyService?: boolean;
    createStartMenuShortcut?: boolean;
    createDesktopShortcut?: boolean;
  }

  let {
    locale,
    scope,
    installDir,
    payloadCaddyVersion,
    installCaddy = $bindable(true),
    installCaddyService = $bindable(false),
    createStartMenuShortcut = $bindable(true),
    createDesktopShortcut = $bindable(true),
  }: Props = $props();

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }
</script>

<div class="flex flex-col gap-1">
  <h1 class="text-xl font-semibold text-foreground">{t('components.title')}</h1>
  <p class="text-[13px] text-muted-fg">{t('components.subtitle')}</p>
</div>

<div class="grid gap-2">
  <div class="flex items-start gap-3 rounded-lg border border-border-subtle bg-surface/80 p-3">
    <input type="checkbox" checked disabled class="mt-1 h-4 w-4 accent-accent" />
    <div class="flex-1">
      <div class="flex items-center gap-2">
        <span class="text-sm font-semibold text-foreground">
          {t('components.coreTitle')}
        </span>
        <span
          class="rounded border border-border bg-elevated px-2 py-0.5 text-xs text-secondary-fg"
        >
          {t('components.requiredBadge')}
        </span>
      </div>
      <div class="text-[13px] text-muted-fg">{t('components.coreDesc')}</div>
    </div>
  </div>

  <label
    class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 transition-colors hover:bg-surface-hover"
  >
    <input
      type="checkbox"
      bind:checked={installCaddy}
      onchange={() => {
        if (!installCaddy) installCaddyService = false;
      }}
      class="mt-1 h-4 w-4 accent-accent"
    />
    <div class="flex-1">
      <div class="text-sm font-semibold text-foreground">
        {payloadCaddyVersion
          ? t('components.caddyTitle', { version: payloadCaddyVersion })
          : t('components.caddyTitleGeneric')}
      </div>
      <div class="text-[13px] text-muted-fg">{t('components.caddyDesc')}</div>
    </div>
  </label>

  <label
    class="flex items-start gap-3 rounded-lg border p-3 transition-colors {scope === 'all_users' &&
    installCaddy
      ? 'cursor-pointer border-border bg-surface hover:bg-surface-hover'
      : 'cursor-not-allowed border-border-subtle bg-surface/40 opacity-55'}"
  >
    <input
      type="checkbox"
      disabled={scope !== 'all_users' || !installCaddy}
      bind:checked={installCaddyService}
      class="mt-1 h-4 w-4 accent-accent"
    />
    <div class="flex-1">
      <div class="text-sm font-semibold text-foreground">
        {t('components.serviceTitle')}
      </div>
      <div class="text-[13px] text-muted-fg">
        {scope === 'all_users' && installCaddy
          ? t('components.serviceDesc')
          : t('components.serviceDisabledHint')}
      </div>
    </div>
  </label>

  <div class="flex flex-wrap gap-5 px-1 pt-0.5 text-[13px] text-secondary-fg">
    <label class="flex cursor-pointer items-center gap-2">
      <input type="checkbox" bind:checked={createStartMenuShortcut} class="h-4 w-4 accent-accent" />
      <span>{t('components.startMenu')}</span>
    </label>
    <label class="flex cursor-pointer items-center gap-2">
      <input type="checkbox" bind:checked={createDesktopShortcut} class="h-4 w-4 accent-accent" />
      <span>{t('components.desktopShortcut')}</span>
    </label>
  </div>
</div>

<div
  class="mt-auto flex items-center justify-between gap-4 rounded-lg border border-border-subtle bg-surface/65 px-3.5 py-2 text-xs"
>
  <div class="flex min-w-0 items-center gap-2">
    <span class="shrink-0 text-muted-fg">{t('components.summaryHeading')}:</span>
    <span class="truncate font-mono text-secondary-fg" title={installDir}>
      {installDir}
    </span>
  </div>
  <span class="shrink-0 rounded border border-border bg-elevated px-2 py-0.5 text-secondary-fg">
    {t(scope === 'all_users' ? 'maintenance.scopeAllUsers' : 'maintenance.scopeCurrentUser')}
  </span>
</div>
