<script lang="ts">
  import { formatProbeMessage, t } from '../i18n/localizationService.svelte';
  import { Badge, Button, CopyButton, Icon, Switch, Tooltip, cn } from '../ui';
  import type { BackendProbeResult, Route } from '../../types/route';

  interface Props {
    route: Route;
    cachedProbe?: BackendProbeResult;
    dnsStatus: 'healthy' | 'warning' | 'error' | 'checking' | 'unchecked';
    protocolHint: string;
    isHighlighted: boolean;
    isProbing: boolean;
    onClearHighlight: () => void;
    onProbeUpstream: (route: Route) => void | Promise<void>;
    onOpenDnsDiagnostic: (domain: string, targetHost?: string, targetPort?: number) => void;
    onToggle: (route: Route) => void | Promise<void>;
    onOpenInBrowser: (route: Route) => void | Promise<void>;
    onEdit: (route: Route) => void;
    onDelete: (route: Route) => void;
  }

  let {
    route,
    cachedProbe,
    dnsStatus,
    protocolHint,
    isHighlighted,
    isProbing,
    onClearHighlight,
    onProbeUpstream,
    onOpenDnsDiagnostic,
    onToggle,
    onOpenInBrowser,
    onEdit,
    onDelete,
  }: Props = $props();

  const upstreamAddr = $derived(`${route.target.host}:${route.target.port}`);
  const isActive = $derived(route.status === 'Active');
  const dnsHint = $derived(
    t('routes.dnsTooltip', {
      status: t(`routes.dnsStatus.${dnsStatus}`),
    })
  );
  const probeHint = $derived(
    cachedProbe ? formatProbeMessage(cachedProbe) : t('routes.probeTooltipDefault')
  );
</script>

{#snippet upstreamPill()}
  <div
    class="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2.5 py-1"
  >
    <Tooltip text={probeHint}>
      <button
        type="button"
        aria-label={probeHint}
        class="flex size-3.5 shrink-0 items-center justify-center"
        onclick={() => onProbeUpstream(route)}
      >
        <span
          class={cn(
            'size-1.5 rounded-full',
            cachedProbe?.is_reachable
              ? 'bg-success-fg'
              : cachedProbe && !cachedProbe.is_reachable
                ? 'bg-danger-fg'
                : 'bg-muted-fg'
          )}
        ></span>
      </button>
    </Tooltip>
    <Tooltip text={upstreamAddr} class="min-w-0 flex-1">
      <span class="truncate font-mono text-xs font-medium text-secondary-fg">
        {upstreamAddr}
      </span>
    </Tooltip>
    <CopyButton
      text={upstreamAddr}
      title={t('routes.copyTarget')}
      toastNotice={t('routes.copyTarget')}
    />
  </div>
{/snippet}

{#snippet routeActions()}
  <div class="flex shrink-0 items-center gap-1">
    <Tooltip text={t('routes.probeBtnTooltip')}>
      <Button
        variant="outline"
        size="sm"
        onclick={() => onProbeUpstream(route)}
        loading={isProbing}
        ariaLabel={t('routes.probeBtnTooltip')}
      >
        <Icon name="clock" size={12} />
        <span>{t('routes.probeBtnShort')}</span>
      </Button>
    </Tooltip>

    <Tooltip text={t('routes.dnsBtnTooltip')}>
      <Button
        variant="outline"
        size="sm"
        onclick={() => onOpenDnsDiagnostic(route.domain, route.target.host, route.target.port)}
        ariaLabel={t('routes.dnsBtnTooltip')}
      >
        <Icon name="globe" size={12} />
        <span>DNS</span>
      </Button>
    </Tooltip>

    <Tooltip text={t('routes.openBrowser')}>
      <Button
        variant="outline"
        size="icon"
        onclick={() => onOpenInBrowser(route)}
        ariaLabel={t('routes.openBrowser')}
      >
        <Icon name="external-link" size={13} />
      </Button>
    </Tooltip>

    <Tooltip text={t('routes.editBtnTooltip')}>
      <Button
        variant="outline"
        size="icon"
        onclick={() => onEdit(route)}
        ariaLabel={t('routes.editBtnTooltip')}
      >
        <Icon name="edit" size={13} />
      </Button>
    </Tooltip>

    <Tooltip text={t('routes.delete')}>
      <Button
        variant="outline"
        size="icon"
        onclick={() => onDelete(route)}
        ariaLabel={t('routes.delete')}
      >
        <Icon name="trash" size={13} class="text-danger-fg" />
      </Button>
    </Tooltip>
  </div>
{/snippet}

<div
  role="listitem"
  data-route-id={route.id}
  onpointerenter={() => {
    if (isHighlighted) onClearHighlight();
  }}
  onpointerdown={() => {
    if (isHighlighted) onClearHighlight();
  }}
  onfocusin={() => {
    if (isHighlighted) onClearHighlight();
  }}
  class={cn(
    'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2.5 px-4 py-3.5 transition-[background-color,box-shadow,opacity] duration-300 hover:bg-surface-hover/50',
    'lg:grid-cols-[minmax(0,1fr)_205px_344px] lg:gap-x-4',
    !isActive && 'bg-canvas/40 opacity-75',
    isHighlighted && '!opacity-100 bg-accent-subtle/45 ring-1 ring-inset ring-accent'
  )}
>
  <!-- Col 1: Domain + Protocol/Cert Hint (+ inline IP on narrow screens) -->
  <div class="col-start-1 row-start-1 flex min-w-0 items-center gap-3">
    <Tooltip text={dnsHint}>
      <button
        type="button"
        aria-label={dnsHint}
        class="flex size-5 shrink-0 items-center justify-center rounded-full transition-transform hover:scale-125"
        onclick={() => onOpenDnsDiagnostic(route.domain, route.target.host, route.target.port)}
      >
        <span
          class={cn(
            'size-2 rounded-full',
            dnsStatus === 'healthy' && 'bg-success-fg',
            dnsStatus === 'warning' && 'bg-warning-fg',
            dnsStatus === 'error' && 'bg-danger-fg',
            dnsStatus === 'checking' && 'bg-accent animate-pulse',
            dnsStatus === 'unchecked' && 'bg-muted-fg'
          )}
        ></span>
      </button>
    </Tooltip>

    <div class="flex min-w-0 flex-1 flex-col gap-0.5">
      <div class="flex min-w-0 items-center gap-2">
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <Tooltip text={route.domain} class="min-w-0 max-w-full">
            <span class="truncate font-mono text-sm font-semibold text-foreground">
              {route.domain}
            </span>
          </Tooltip>
          <CopyButton text={route.domain} title={t('routes.copyDomain')} />
        </div>
        <div class="shrink-0 lg:hidden">
          {@render upstreamPill()}
        </div>
      </div>
      <div class="hidden items-center gap-2 lg:flex">
        <span class="truncate text-[11px] text-muted-fg">
          {protocolHint}
        </span>
        {#if route.custom_headers && route.custom_headers.length > 0}
          <Tooltip
            text={t('routes.customHeadersTooltip', {
              count: route.custom_headers.length,
            })}
          >
            <Badge variant="neutral" size="sm">
              <span class="font-mono text-[10px]">
                {t('routes.extraHeaders', { count: route.custom_headers.length })}
              </span>
            </Badge>
          </Tooltip>
        {/if}
      </div>
    </div>
  </div>

  <!-- Col 2 (wide): Fixed-width Upstream Column so IP aligns vertically across all rows -->
  <div class="hidden lg:col-start-2 lg:row-start-1 lg:flex lg:min-w-0 lg:items-center lg:gap-2">
    <div class="flex shrink-0 items-center gap-1 text-muted-fg" aria-hidden="true">
      <span class="h-px w-4 bg-border"></span>
      <Icon name="chevron-right" size={14} />
    </div>
    <div class="min-w-0 flex-1">
      {@render upstreamPill()}
    </div>
  </div>

  <!-- Col 3 (wide) / Row 1 Right Corner (narrow): Active Badge + Switch + Actions -->
  <div
    class="col-start-2 row-start-1 flex items-center justify-end gap-2.5 lg:col-start-3 lg:w-full"
  >
    <div class="flex items-center gap-2">
      <Badge
        variant={isActive ? 'success' : 'neutral'}
        size="sm"
        class="hidden min-w-[78px] justify-center lg:inline-flex"
      >
        {isActive ? t('routes.badgeActive') : t('routes.badgeInactive')}
      </Badge>
      <Switch size="sm" checked={isActive} onchange={() => onToggle(route)} />
    </div>

    <div class="hidden lg:flex lg:items-center">
      {@render routeActions()}
    </div>
  </div>

  <!-- Narrow (< lg) Row 2: Subtitle, Active Badge & Action Buttons -->
  <div
    class="col-span-2 row-start-2 flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle/70 pt-2 lg:hidden"
  >
    <div class="flex min-w-0 flex-wrap items-center gap-2">
      <Badge variant={isActive ? 'success' : 'neutral'} size="sm">
        {isActive ? t('routes.badgeActive') : t('routes.badgeInactive')}
      </Badge>
      <span class="truncate text-[11px] text-muted-fg">
        {protocolHint}
      </span>
      {#if route.custom_headers && route.custom_headers.length > 0}
        <Tooltip
          text={t('routes.customHeadersTooltip', {
            count: route.custom_headers.length,
          })}
        >
          <Badge variant="neutral" size="sm">
            <span class="font-mono text-[10px]">
              {t('routes.extraHeaders', { count: route.custom_headers.length })}
            </span>
          </Badge>
        </Tooltip>
      {/if}
    </div>

    {@render routeActions()}
  </div>
</div>
