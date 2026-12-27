<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Button, Collapsible, CopyButton } from '../ui';
  import type { CaddyDiscoveryResult } from '../../types/gateway';

  interface Props {
    open?: boolean;
    discovery: CaddyDiscoveryResult | null;
    hasRegisteredService: boolean;
    adminEndpoint: string;
    customBinaryPathInput?: string;
    onSelectBinaryFile: () => void | Promise<void>;
    onApplyCustomPath: () => void | Promise<void>;
    onResetCustomPath: () => void | Promise<void>;
  }

  let {
    open = $bindable(false),
    discovery,
    hasRegisteredService,
    adminEndpoint,
    customBinaryPathInput = $bindable(''),
    onSelectBinaryFile,
    onApplyCustomPath,
    onResetCustomPath,
  }: Props = $props();
</script>

<Collapsible
  bind:open
  title={t('gateway.detailsTitle')}
  subtitle={open ? t('gateway.detailsToggleHide') : t('gateway.detailsToggleShow')}
>
  <div class="flex flex-col divide-y divide-border-subtle text-[13px]">
    <div class="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
      <span class="font-medium text-muted-fg">{t('gateway.adminApiEndpointLabel')}</span>
      <div class="flex items-center gap-1.5">
        <Badge
          variant={typeof discovery?.admin_api_status === 'object' &&
          discovery.admin_api_status.status === 'reachable'
            ? 'success'
            : 'neutral'}
          size="sm"
          dot
        >
          {typeof discovery?.admin_api_status === 'object' &&
          discovery.admin_api_status.status === 'reachable'
            ? t('gateway.adminApiReachable')
            : t('gateway.adminApiUnreachable')}
        </Badge>
        <code
          class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-xs text-foreground"
        >
          {adminEndpoint}
        </code>
        <CopyButton text={adminEndpoint} title={t('common.copy')} />
      </div>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
      <span class="font-medium text-muted-fg">{t('gateway.serviceNameLabel')}</span>
      {#if hasRegisteredService && discovery?.service_name}
        <code class="font-mono text-xs text-foreground">{discovery.service_name}</code>
      {:else}
        <span class="text-xs text-muted-fg">{t('gateway.serviceNotRegistered')}</span>
      {/if}
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
      <span class="font-medium text-muted-fg">{t('gateway.bundledBinaryPathLabel')}</span>
      {#if discovery?.bundled_binary_path}
        <div class="flex max-w-full min-w-0 items-center gap-1.5">
          <code class="truncate font-mono text-xs text-foreground">
            {discovery.bundled_binary_path}
          </code>
          <CopyButton text={discovery.bundled_binary_path} title={t('common.copyPath')} />
        </div>
      {:else}
        <span class="text-xs text-muted-fg">{t('gateway.notInstalledShort')}</span>
      {/if}
    </div>

    <div class="flex flex-col gap-2 pt-3">
      <span class="font-medium text-muted-fg">{t('gateway.customPathTitle')}</span>
      <div class="flex flex-wrap items-center gap-2">
        <input
          type="text"
          bind:value={customBinaryPathInput}
          placeholder={t('gateway.customPathPlaceholder')}
          class="h-[var(--density-control-height-sm)] min-w-[240px] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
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
      {#if hasRegisteredService}
        <span class="text-xs text-muted-fg">{t('gateway.windowsBinaryNote')}</span>
      {/if}
      {#if discovery?.binary_path}
        <span class="text-xs text-secondary-fg">
          {discovery?.found_in_path
            ? t('gateway.detectedInPathLabel')
            : t('gateway.detectedBinaryShort')}:
          <code class="ml-1 font-mono text-foreground">{discovery.binary_path}</code>
        </span>
      {/if}
    </div>
  </div>
</Collapsible>
