<script lang="ts">
  import { onMount } from 'svelte';
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Button, Card, Icon, Switch } from '../ui';
  import { settingsService } from './settingsService.svelte';
  import { updaterService } from '../updater/updaterService.svelte';
  import type { BadgeVariant } from '../../types/tokens';
  import type { DistributionMode } from '../../types/updater';

  const status = $derived(updaterService.status);

  const distributionLabel = $derived.by(() => {
    const mode: DistributionMode = status?.distributionMode ?? 'unknown';
    switch (mode) {
      case 'installed_nsis':
        return 'NSIS';
      case 'installed_custom':
        return t('settings.updates.modeInstalledCustom');
      case 'installed_deb':
        return 'DEB';
      case 'installed_app_image':
        return 'AppImage';
      case 'portable':
        return t('settings.updates.modePortable');
      case 'dev_build':
        return t('settings.updates.modeDev');
      default:
        return t('settings.updates.modeUnknown');
    }
  });

  const distributionVariant = $derived.by((): BadgeVariant => {
    const mode: DistributionMode = status?.distributionMode ?? 'unknown';
    if (mode === 'portable') return 'warning';
    if (
      mode === 'installed_nsis' ||
      mode === 'installed_custom' ||
      mode === 'installed_deb' ||
      mode === 'installed_app_image'
    ) {
      return 'info';
    }
    return 'neutral';
  });

  const progressPercent = $derived.by(() => {
    const p = updaterService.progress;
    if (!p) return null;
    if (p.event === 'finished') return 100;
    if (!p.totalBytes || p.totalBytes <= 0) return null;
    return Math.min(100, Math.round((p.downloadedBytes / p.totalBytes) * 100));
  });

  function formatLastChecked(iso: string | null | undefined): string {
    if (!iso) return t('settings.updates.neverChecked');
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return iso;
    return parsed.toLocaleString();
  }

  onMount(() => {
    void updaterService.loadStatus();
  });
</script>

<Card>
  <div class="flex flex-col gap-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-2">
        <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
          {t('settings.updates.title')}
        </h4>
        <Badge variant="neutral" size="sm" testId="updater-current-version">
          v{status?.currentVersion ?? '—'}
        </Badge>
        <Badge variant={distributionVariant} size="sm" testId="updater-distribution-badge">
          {distributionLabel}
        </Badge>
      </div>

      <Button
        variant="secondary"
        size="sm"
        loading={updaterService.checking}
        disabled={updaterService.checking ||
          updaterService.installing ||
          (status !== null && !status.configured)}
        onclick={() => void updaterService.checkForUpdates(false)}
        testId="updater-check-btn"
      >
        <Icon name="refresh-cw" size={13} />
        <span>
          {updaterService.checking
            ? t('settings.updates.checking')
            : t('settings.updates.checkBtn')}
        </span>
      </Button>
    </div>

    {#if status && !status.configured}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs text-muted-fg"
        data-testid="updater-not-configured"
      >
        <Icon name="info" size={14} class="mt-0.5 shrink-0" />
        <span>{t('settings.updates.notConfiguredHint')}</span>
      </div>
    {:else if status && !status.inPlaceSupported}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-warning-border bg-warning-bg px-3 py-2 text-xs text-warning-fg"
        data-testid="updater-portable-hint"
      >
        <Icon name="alert-triangle" size={14} class="mt-0.5 shrink-0" />
        <span>{t('settings.updates.portableHint')}</span>
      </div>
    {/if}

    {#if updaterService.error}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
        data-testid="updater-error-banner"
      >
        <Icon name="alert-triangle" size={14} class="mt-0.5 shrink-0" />
        <span>{updaterService.error}</span>
      </div>
    {/if}

    {#if status?.pendingUpdate}
      <div
        class="flex flex-col gap-3 rounded-[var(--radius-md)] border border-info-border bg-info-bg/50 p-3.5"
        data-testid="updater-available-card"
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-col gap-0.5">
            <span class="text-[13px] font-semibold text-foreground">
              {t('settings.updates.availableHeader', {
                version: status.pendingUpdate.version,
              })}
            </span>
            {#if status.pendingUpdate.pubDate}
              <span class="text-xs text-muted-fg">
                {t('settings.updates.publishedAt', { date: status.pendingUpdate.pubDate })}
              </span>
            {/if}
          </div>

          <Button
            variant="primary"
            size="sm"
            loading={updaterService.installing}
            disabled={!status.inPlaceSupported ||
              updaterService.installing ||
              updaterService.checking}
            onclick={() => void updaterService.installPendingUpdate()}
            testId="updater-install-btn"
          >
            <Icon name="download" size={13} />
            <span>
              {updaterService.installing
                ? t('settings.updates.installing')
                : t('settings.updates.installBtn')}
            </span>
          </Button>
        </div>

        {#if status.pendingUpdate.notes}
          <pre
            class="m-0 max-h-40 overflow-auto rounded-[var(--radius-sm)] border border-border-subtle bg-background p-2.5 font-sans text-xs whitespace-pre-wrap text-secondary-fg">{status
              .pendingUpdate.notes}</pre>
        {/if}

        {#if updaterService.installing}
          <div class="flex flex-col gap-1.5" data-testid="updater-progress-bar">
            <div class="flex items-center justify-between text-xs text-secondary-fg">
              <span>{t('settings.updates.downloadingProgress')}</span>
              <span class="font-mono tabular-nums">
                {progressPercent !== null ? `${progressPercent}%` : '…'}
              </span>
            </div>
            <div class="h-1.5 w-full overflow-hidden rounded-full bg-border-subtle">
              <div
                class="h-full bg-brand transition-[width] duration-150"
                style:width={progressPercent !== null ? `${progressPercent}%` : '35%'}
              ></div>
            </div>
          </div>
        {/if}

        <p class="m-0 text-xs text-muted-fg">{t('settings.updates.dataPreservedNote')}</p>
      </div>
    {:else if status?.state === 'up_to_date'}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-success-border bg-success-bg px-3 py-2 text-xs text-success-fg"
        data-testid="updater-up-to-date"
      >
        <Icon name="check-circle" size={14} class="shrink-0" />
        <span>
          {t('settings.updates.upToDateDesc', { version: status.currentVersion })}
        </span>
      </div>
    {/if}

    <div class="divide-y divide-border-subtle border-t border-border-subtle">
      <div class="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
        <span class="text-muted-fg">{t('settings.updates.lastCheckedLabel')}</span>
        <span class="font-mono text-secondary-fg">
          {formatLastChecked(status?.lastCheckedAt)}
        </span>
      </div>

      {#if status?.endpointDisplay}
        <div class="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
          <span class="text-muted-fg">{t('settings.updates.sourceLabel')}</span>
          <code class="font-mono text-secondary-fg">{status.endpointDisplay}</code>
        </div>
      {/if}

      <div class="flex items-center justify-between gap-4 pt-3">
        <div class="flex flex-col gap-0.5">
          <span class="text-[13px] font-medium text-foreground">
            {t('settings.updates.checkOnStartupLabel')}
          </span>
          <span class="text-xs text-muted-fg">
            {t('settings.updates.checkOnStartupDesc')}
          </span>
        </div>
        <Switch
          checked={settingsService.settings.checkUpdatesOnStartup ?? false}
          ariaLabel={t('settings.updates.checkOnStartupLabel')}
          testId="toggle-check-updates-startup"
          onchange={(checked) => {
            void settingsService.patchSettings({ checkUpdatesOnStartup: checked });
          }}
        />
      </div>
    </div>
  </div>
</Card>
