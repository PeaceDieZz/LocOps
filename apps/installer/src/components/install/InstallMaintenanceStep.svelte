<script lang="ts">
  import { AlertTriangle, RefreshCw, Trash2 } from '@lucide/svelte';
  import { formatMessage } from '../../i18n/messages';
  import { canConfirmMaintenanceReinstall } from '../../lib/wizardState';
  import type { InstallerContextSnapshot, InstallerLocale } from '../../types/installer';

  interface Props {
    context: InstallerContextSnapshot;
    locale: InstallerLocale;
    targetVersion: string;
    downgradeAcknowledged?: boolean;
    onReinstall: () => void;
    onUninstall: () => void;
  }

  let {
    context,
    locale,
    targetVersion,
    downgradeAcknowledged = $bindable(false),
    onReinstall,
    onUninstall,
  }: Props = $props();

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }
</script>

{#if context.existingInstall}
  <div class="flex flex-col gap-1">
    <div class="flex items-center gap-2">
      <span
        class="rounded-full border border-info-border bg-info-bg px-2.5 py-0.5 text-xs font-medium text-info-fg"
      >
        {#if context.versionRelation === 'upgrade'}
          {t('maintenance.upgradeBadge', { version: targetVersion })}
        {:else if context.versionRelation === 'downgrade'}
          {t('maintenance.downgradeBadge', {
            installed: context.existingInstall.version ?? '?',
          })}
        {:else if context.versionRelation === 'same'}
          {t('maintenance.sameBadge', { version: targetVersion })}
        {:else}
          {t('maintenance.existingBadge')}
        {/if}
      </span>
    </div>
    <h1 class="text-xl font-semibold text-foreground">{t('maintenance.title')}</h1>
    <p class="text-[13px] text-muted-fg">
      {t('maintenance.subtitle', {
        installed: context.existingInstall.version ? `v${context.existingInstall.version}` : '',
        scope: t(
          context.existingInstall.scope === 'all_users'
            ? 'maintenance.scopeAllUsers'
            : 'maintenance.scopeCurrentUser'
        ),
      })}
    </p>
  </div>

  <div class="rounded-xl border border-border-subtle bg-surface/75 px-3.5 py-2.5 text-xs">
    <div class="mb-2 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
      {t('maintenance.summaryHeading')}
    </div>
    <div class="grid grid-cols-2 gap-x-4 gap-y-1.5">
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted-fg">{t('maintenance.summaryVersion')}:</span>
        <span class="font-mono font-medium text-foreground">
          {context.existingInstall.version ? `v${context.existingInstall.version}` : '—'}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted-fg">{t('maintenance.summaryScope')}:</span>
        <span class="font-medium text-foreground">
          {t(
            context.existingInstall.scope === 'all_users'
              ? 'maintenance.scopeAllUsers'
              : 'maintenance.scopeCurrentUser'
          )}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted-fg">{t('maintenance.summaryCaddy')}:</span>
        <span
          class={context.existingInstall.bundledCaddy
            ? 'font-medium text-success-fg'
            : 'text-muted-fg'}
        >
          {t(
            context.existingInstall.bundledCaddy
              ? 'maintenance.statusInstalled'
              : 'maintenance.statusNotInstalled'
          )}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted-fg">{t('maintenance.summaryService')}:</span>
        <span
          class={context.existingInstall.caddyServiceInstalled
            ? 'font-medium text-success-fg'
            : 'text-muted-fg'}
        >
          {t(
            context.existingInstall.caddyServiceInstalled
              ? 'maintenance.statusInstalled'
              : 'maintenance.statusNotInstalled'
          )}
        </span>
      </div>
      <div class="col-span-2 flex items-center gap-2 border-t border-border-subtle/70 pt-1.5">
        <span class="shrink-0 text-muted-fg">{t('maintenance.summaryPath')}:</span>
        <span
          class="truncate font-mono text-secondary-fg select-text"
          title={context.existingInstall.installDir}
        >
          {context.existingInstall.installDir}
        </span>
      </div>
    </div>
  </div>

  {#if context.versionRelation === 'downgrade'}
    <div
      class="flex flex-col gap-2 rounded-lg border border-warning-border bg-warning-bg p-3 text-[13px] text-warning-fg"
    >
      <div class="flex items-start gap-2">
        <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
        <span>
          {t('maintenance.downgradeWarn', {
            version: targetVersion,
            installed: context.existingInstall.version ?? '?',
          })}
        </span>
      </div>
      <label class="flex cursor-pointer items-center gap-2 text-foreground">
        <input type="checkbox" bind:checked={downgradeAcknowledged} class="h-4 w-4 accent-accent" />
        <span>{t('maintenance.downgradeAllowCheck')}</span>
      </label>
    </div>
  {/if}

  <div class="grid gap-2.5">
    <button
      type="button"
      disabled={!context.hasPayload ||
        !canConfirmMaintenanceReinstall(context, downgradeAcknowledged)}
      onclick={onReinstall}
      class="flex items-start gap-3.5 rounded-xl border border-border bg-surface p-3.5 text-left transition-all hover:border-accent hover:bg-surface-hover disabled:opacity-45"
    >
      <div
        class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-subtle text-accent"
      >
        <RefreshCw class="h-4.5 w-4.5" />
      </div>
      <div class="flex flex-col gap-0.5">
        <span class="text-sm font-semibold text-foreground">
          {t('maintenance.optionReinstallTitle', { version: targetVersion })}
        </span>
        <span class="text-[13px] text-muted-fg">{t('maintenance.optionReinstallDesc')}</span>
      </div>
    </button>

    <button
      type="button"
      onclick={onUninstall}
      class="flex items-start gap-3.5 rounded-xl border border-border bg-surface p-3.5 text-left transition-all hover:border-danger-border hover:bg-surface-hover"
    >
      <div
        class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-danger-bg text-danger-fg"
      >
        <Trash2 class="h-4.5 w-4.5" />
      </div>
      <div class="flex flex-col gap-0.5">
        <span class="text-sm font-semibold text-foreground">
          {t('maintenance.optionUninstallTitle')}
        </span>
        <span class="text-[13px] text-muted-fg">{t('maintenance.optionUninstallDesc')}</span>
      </div>
    </button>
  </div>
{/if}
