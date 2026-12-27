<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Button, CopyButton, Icon, Skeleton, cn } from '../ui';
  import type { CaddyDiscoveryResult } from '../../types/gateway';

  interface Props {
    discovery: CaddyDiscoveryResult | null;
    isChecking: boolean;
    isRunning: boolean;
    isInstalled: boolean;
    hasRegisteredService: boolean;
    activeRoutesCount: number;
    isOperating: boolean;
    operatingAction:
      'start' | 'stop' | 'restart' | 'install' | 'uninstall' | 'remove_files' | 'download' | null;
    customBinaryPathInput?: string;
    onPerformAction: (action: 'start' | 'stop' | 'restart') => void | Promise<void>;
    onOpenDownloadModal: (installService: boolean, autoStart: boolean) => void;
    onOpenInstallModal: () => void;
    onOpenUninstallModal: () => void;
    onOpenRemoveFilesModal: () => void;
    onSelectBinaryFile: () => void | Promise<void>;
    onApplyCustomPath: () => void | Promise<void>;
    onResetCustomPath: () => void | Promise<void>;
    onNavigateToRoutes: () => void;
  }

  let {
    discovery,
    isChecking,
    isRunning,
    isInstalled,
    hasRegisteredService,
    activeRoutesCount,
    isOperating,
    operatingAction,
    customBinaryPathInput = $bindable(''),
    onPerformAction,
    onOpenDownloadModal,
    onOpenInstallModal,
    onOpenUninstallModal,
    onOpenRemoveFilesModal,
    onSelectBinaryFile,
    onApplyCustomPath,
    onResetCustomPath,
    onNavigateToRoutes,
  }: Props = $props();
</script>

{#if !discovery && isChecking}
  <div
    class="flex flex-col gap-4 rounded-[var(--radius-lg)] border border-border-subtle bg-surface p-5"
    aria-busy="true"
  >
    <Skeleton width="180px" height="20px" />
    <Skeleton width="58%" height="16px" />
    <div class="grid grid-cols-1 gap-3 pt-2 md:grid-cols-3">
      <Skeleton height="84px" rounded="var(--radius-md)" />
      <Skeleton height="84px" rounded="var(--radius-md)" />
      <Skeleton height="84px" rounded="var(--radius-md)" />
    </div>
  </div>
{:else}
  <section
    class="overflow-hidden rounded-[var(--radius-lg)] border border-border-subtle bg-surface"
  >
    <div class="flex flex-col gap-4 p-5 lg:p-6">
      <!-- Status Row -->
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5">
          <span class="relative flex size-2.5 shrink-0 items-center justify-center">
            {#if isRunning}
              <span
                class="absolute inline-flex size-full animate-ping rounded-full bg-success-fg opacity-45"
              ></span>
            {/if}
            <span
              class={cn(
                'relative inline-flex size-2.5 rounded-full',
                isRunning ? 'bg-success-fg' : !isInstalled ? 'bg-muted-fg' : 'bg-warning-fg'
              )}
            ></span>
          </span>
          <span class="text-sm font-semibold text-foreground">
            {#if isRunning}
              {t('gateway.activeTitle')}
            {:else if !isInstalled}
              {t('gateway.notInstalledTitle')}
            {:else}
              {t('gateway.stoppedTitle')}
            {/if}
          </span>
        </div>

        <Badge
          variant={isRunning ? 'success' : !isInstalled ? 'neutral' : 'warning'}
          size="sm"
          dot
          pill
        >
          {#if isRunning}
            {t('gateway.statusRunning')}
          {:else if !isInstalled}
            {t('gateway.statusNotInstalled')}
          {:else}
            {t('gateway.statusStopped')}
          {/if}
        </Badge>
      </div>

      <!-- Description & Binary Path -->
      <div class="flex flex-col gap-2">
        <h2 class="m-0 text-base font-semibold text-foreground">
          {#if isRunning}
            {t('gateway.activeDesc')}
          {:else if !isInstalled}
            {t('gateway.notInstalledDesc')}
          {:else}
            {t('gateway.stoppedDesc')}
          {/if}
        </h2>
        <p class="m-0 text-[13px] text-secondary-fg">{t('gateway.heroSubtext')}</p>

        {#if isInstalled && discovery?.binary_path}
          <div
            class="mt-1 flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
          >
            <span class="font-medium text-muted-fg">
              {discovery.service_name
                ? t('gateway.serviceExecutableLabel', { name: discovery.service_name })
                : t('gateway.detectedBinaryLabel')}
            </span>
            <code class="min-w-0 flex-1 truncate font-mono text-foreground">
              {discovery.binary_path}
            </code>
            <CopyButton text={discovery.binary_path} title={t('common.copyPath')} />
          </div>
        {:else if !isInstalled}
          <div
            class="mt-1 flex flex-col gap-3 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg/50 p-3.5"
          >
            <div class="flex flex-wrap items-center justify-between gap-2.5">
              <div class="flex flex-col gap-0.5">
                <span class="text-xs font-semibold text-foreground">
                  {t('gateway.downloadBundledTitle')}
                </span>
                <span class="text-xs text-secondary-fg">
                  {t('gateway.downloadBundledDesc')}
                </span>
              </div>
              <Button
                variant="primary"
                size="sm"
                loading={operatingAction === 'download'}
                disabled={isOperating || isChecking}
                onclick={() => onOpenDownloadModal(true, true)}
              >
                {#if operatingAction !== 'download'}
                  <Icon name="download" size={13} />
                {/if}
                <span>{t('gateway.downloadBundledCaddy')}</span>
              </Button>
            </div>
            <div class="flex flex-col gap-2 border-t border-border-subtle pt-2.5">
              <div class="flex flex-col gap-0.5">
                <span class="text-xs font-semibold text-warning-fg">
                  {t('gateway.customPathTitle')}
                </span>
                <span class="text-xs text-secondary-fg">{t('gateway.customPathDesc')}</span>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  bind:value={customBinaryPathInput}
                  placeholder={t('gateway.customPathPlaceholder')}
                  class="h-[var(--density-control-height-sm)] min-w-[220px] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
                />
                <Button variant="secondary" size="sm" onclick={onSelectBinaryFile}>
                  {t('gateway.browseFile')}
                </Button>
                <Button variant="primary" size="sm" onclick={onApplyCustomPath}>
                  {t('gateway.applyPath')}
                </Button>
                {#if customBinaryPathInput}
                  <Button variant="outline" size="sm" onclick={onResetCustomPath}>
                    {t('gateway.resetPath')}
                  </Button>
                {/if}
              </div>
            </div>
          </div>
        {/if}

        <!-- Lifecycle Controls -->
        {#if isInstalled}
          <div class="flex flex-wrap items-center gap-2 pt-2">
            {#if hasRegisteredService && !isRunning}
              <Button
                variant="primary"
                size="sm"
                loading={operatingAction === 'start'}
                onclick={() => onPerformAction('start')}
                disabled={isOperating || isChecking}
              >
                {#if operatingAction !== 'start'}
                  <Icon name="play" size={13} />
                {/if}
                <span>
                  {operatingAction === 'start' ? t('gateway.operating') : t('gateway.start')}
                </span>
              </Button>
            {:else if isRunning}
              <Button
                variant="secondary"
                size="sm"
                onclick={() => onPerformAction('restart')}
                disabled={isOperating || isChecking}
              >
                <Icon
                  name="rotate-cw"
                  size={13}
                  class={cn(operatingAction === 'restart' && 'animate-spin')}
                />
                <span>
                  {operatingAction === 'restart' ? t('gateway.operating') : t('gateway.restart')}
                </span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                onclick={() => onPerformAction('stop')}
                disabled={isOperating || isChecking}
              >
                <Icon name="square" size={12} />
                <span>
                  {operatingAction === 'stop' ? t('gateway.operating') : t('gateway.stop')}
                </span>
              </Button>
            {/if}
            {#if discovery?.bundled_binary_path && !hasRegisteredService}
              <Button
                variant={isRunning ? 'secondary' : 'primary'}
                size="sm"
                loading={operatingAction === 'install'}
                onclick={onOpenInstallModal}
                disabled={isOperating || isChecking}
              >
                {#if operatingAction !== 'install'}
                  <Icon name="plus" size={13} />
                {/if}
                <span>{t('gateway.installService')}</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                loading={operatingAction === 'remove_files'}
                onclick={onOpenRemoveFilesModal}
                disabled={isOperating || isChecking}
              >
                <Icon name="trash" size={12} />
                <span>{t('gateway.removeBundledFiles')}</span>
              </Button>
            {:else if !discovery?.bundled_binary_path}
              <Button
                variant="secondary"
                size="sm"
                loading={operatingAction === 'download'}
                onclick={() => onOpenDownloadModal(!hasRegisteredService, !hasRegisteredService)}
                disabled={isOperating || isChecking}
              >
                {#if operatingAction !== 'download'}
                  <Icon name="download" size={13} />
                {/if}
                <span>{t('gateway.downloadBundledCaddy')}</span>
              </Button>
            {/if}
            {#if hasRegisteredService}
              <Button
                variant="outline"
                size="sm"
                loading={operatingAction === 'uninstall'}
                onclick={onOpenUninstallModal}
                disabled={isOperating || isChecking}
              >
                <Icon name="trash" size={12} />
                <span>{t('gateway.uninstallService')}</span>
              </Button>
            {/if}
          </div>
        {/if}
      </div>
    </div>

    <!-- 3-Column Hairline Metrics Strip -->
    <div
      class="grid grid-cols-1 divide-y divide-border-subtle border-t border-border-subtle bg-canvas/35 md:grid-cols-3 md:divide-x md:divide-y-0"
    >
      <div class="flex flex-col gap-1.5 px-5 py-4">
        <span class="text-xs font-medium text-muted-fg">{t('gateway.portsTitle')}</span>
        <div class="flex flex-wrap items-center gap-1.5">
          {#if discovery && discovery.listening_ports.length > 0}
            {#each discovery.listening_ports as port (port)}
              <Badge variant="info" size="sm">
                <span class="font-mono">
                  {port}
                  {port === 80 ? 'HTTP' : port === 443 ? 'HTTPS' : port === 2019 ? 'Admin' : ''}
                </span>
              </Badge>
            {/each}
          {:else}
            <Badge variant="neutral" size="sm">{t('gateway.noListeners')}</Badge>
          {/if}
        </div>
        <span class="text-xs text-secondary-fg">
          {isRunning ? t('gateway.listenersActive') : t('gateway.serviceInactive')}
        </span>
      </div>

      <button
        type="button"
        onclick={onNavigateToRoutes}
        class="group flex flex-col gap-1.5 px-5 py-4 text-left transition-colors hover:bg-surface-hover/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <span class="text-xs font-medium text-muted-fg">{t('nav.routes')}</span>
        <div class="flex items-baseline gap-2">
          <span class="font-mono text-xl font-bold text-foreground tabular-nums">
            {activeRoutesCount}
          </span>
          <span class="text-xs text-secondary-fg">{t('gateway.activeRoutesSuffix')}</span>
        </div>
        <span class="inline-flex items-center gap-1 text-xs font-medium text-accent">
          <span>{t('gateway.goToRoutes')}</span>
          <Icon
            name="chevron-right"
            size={12}
            class="transition-transform group-hover:translate-x-0.5"
          />
        </span>
      </button>

      <div class="flex flex-col gap-1.5 px-5 py-4">
        <span class="text-xs font-medium text-muted-fg">{t('gateway.engineTitle')}</span>
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-mono text-base font-semibold text-foreground">
            {discovery?.version
              ? `Caddy v${discovery.version.replace(/^v+/i, '')}`
              : isInstalled
                ? 'Caddy'
                : t('gateway.notInstalledShort')}
          </span>
          {#if discovery?.is_bundled_binary}
            <Badge variant="info" size="sm">{t('gateway.bundledBadge')}</Badge>
          {/if}
        </div>
        <span class="text-xs text-secondary-fg">
          {discovery?.is_bundled_binary
            ? t('gateway.bundledPathUsed')
            : discovery?.found_in_path
              ? t('gateway.foundInPath')
              : discovery?.binary_path
                ? t('gateway.customPathUsed')
                : t('gateway.binaryNotFound')}
        </span>
      </div>
    </div>
  </section>
{/if}
