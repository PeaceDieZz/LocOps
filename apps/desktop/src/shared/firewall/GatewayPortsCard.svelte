<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Button, Card, Icon, cn } from '../ui';
  import { CONCRETE_FIREWALL_PROFILES, toggleFirewallProfile } from './firewallService.svelte';
  import type {
    ExternalFirewallConflict,
    FirewallProfile,
    GatewayPortState,
    GatewayPortsStatus,
  } from '../../types/firewall';

  interface Props {
    gatewayPorts: GatewayPortsStatus;
    selectedProfiles?: FirewallProfile[];
    gatewayAllProfilesSelected: boolean;
    gatewayProfileDirty: boolean;
    gatewayBothOpen: boolean;
    gatewayHasBlockedPort: boolean;
    gatewayMissingRules: boolean;
    gatewayHasExternalConflictWithAllow: boolean;
    externalConflicts: ExternalFirewallConflict[];
    isLoading: boolean;
    getProfileShortLabel: (profile: FirewallProfile) => string;
    getGatewayStateBadgeVariant: (state: GatewayPortState) => 'success' | 'danger' | 'warning';
    getGatewayStateLabel: (state: GatewayPortState) => string;
    onPrimaryAction: () => void | Promise<void>;
    onApplyProfile: () => void | Promise<void>;
    onOpenOsFirewall: () => void | Promise<void>;
  }

  let {
    gatewayPorts,
    selectedProfiles = $bindable<FirewallProfile[]>(['Private']),
    gatewayAllProfilesSelected,
    gatewayProfileDirty,
    gatewayBothOpen,
    gatewayHasBlockedPort,
    gatewayMissingRules,
    gatewayHasExternalConflictWithAllow,
    externalConflicts,
    isLoading,
    getProfileShortLabel,
    getGatewayStateBadgeVariant,
    getGatewayStateLabel,
    onPrimaryAction,
    onApplyProfile,
    onOpenOsFirewall,
  }: Props = $props();
</script>

<Card>
  <div class="flex flex-col gap-4">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div class="flex min-w-0 items-center gap-3.5">
        <div
          class="flex size-10 shrink-0 items-center justify-center rounded-[var(--radius-md)] border border-accent/25 bg-accent-subtle text-accent"
        >
          <Icon name="shield" size={20} />
        </div>
        <div class="flex min-w-0 flex-col gap-0.5">
          <h2 class="m-0 text-base font-semibold text-foreground">
            {t('ports.gateway.title')}
          </h2>
          <p class="m-0 text-[13px] text-secondary-fg">{t('ports.gateway.subtitle')}</p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2.5">
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="text-xs font-medium text-secondary-fg">
            {t('ports.gateway.profile_label')}
          </span>
          <div
            role="group"
            aria-label={t('ports.gateway.profile_label')}
            class="inline-flex flex-wrap items-center gap-1 rounded-[var(--radius-sm)] border border-border bg-background p-0.5"
          >
            {#each CONCRETE_FIREWALL_PROFILES as prof (prof)}
              {@const active = selectedProfiles.includes(prof)}
              <button
                type="button"
                aria-pressed={active}
                disabled={isLoading}
                onclick={() => {
                  selectedProfiles = toggleFirewallProfile(selectedProfiles, prof);
                }}
                class={cn(
                  'rounded-[4px] px-2 py-1 text-xs font-medium transition-colors disabled:opacity-50',
                  active
                    ? 'bg-accent text-accent-fg shadow-2xs'
                    : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
                )}
              >
                {getProfileShortLabel(prof)}
              </button>
            {/each}
            <button
              type="button"
              aria-pressed={gatewayAllProfilesSelected}
              disabled={isLoading}
              onclick={() => {
                selectedProfiles = toggleFirewallProfile(selectedProfiles, 'Any');
              }}
              class={cn(
                'rounded-[4px] border-l border-border-subtle px-2 py-1 text-xs font-medium transition-colors disabled:opacity-50',
                gatewayAllProfilesSelected
                  ? 'bg-accent text-accent-fg shadow-2xs'
                  : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
              )}
            >
              {t('firewall.profile.short_any')}
            </button>
          </div>
        </div>

        {#if gatewayProfileDirty}
          <Button variant="secondary" size="sm" onclick={onApplyProfile} disabled={isLoading}>
            {t('ports.gateway.apply_profile')}
          </Button>
        {/if}

        <Button
          variant={gatewayBothOpen ? 'secondary' : 'soft'}
          size="sm"
          onclick={onPrimaryAction}
          disabled={isLoading}
        >
          {#if gatewayHasExternalConflictWithAllow}
            {t('ports.gateway.block_ports')}
          {:else if gatewayHasBlockedPort}
            {t('ports.gateway.unblock_ports')}
          {:else if gatewayMissingRules}
            {t('ports.gateway.create_rules')}
          {:else}
            {t('ports.gateway.block_ports')}
          {/if}
        </Button>
      </div>
    </div>

    <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
      <!-- Port 80 HTTP -->
      <div
        class={cn(
          'flex flex-col gap-2 rounded-[var(--radius-md)] border p-4 transition-colors',
          gatewayPorts.port80State === 'open' && 'border-success-border bg-success-bg/50',
          gatewayPorts.port80State === 'blocked' && 'border-danger-border bg-danger-bg/50',
          gatewayPorts.port80State === 'not_configured' && 'border-warning-border bg-warning-bg/50'
        )}
      >
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-lg font-bold text-foreground tabular-nums">80 / TCP</span>
          <Badge variant={getGatewayStateBadgeVariant(gatewayPorts.port80State)}>
            {getGatewayStateLabel(gatewayPorts.port80State)}
          </Badge>
        </div>
        <div class="text-xs text-secondary-fg">HTTP {t('ports.gateway.label_web')}</div>
        {#if gatewayPorts.port80State === 'not_configured' && gatewayPorts.port80ExternalOpen}
          <div class="text-[11px] font-medium text-warning-fg">
            {t('ports.gateway.external_open_hint')}
          </div>
        {/if}
      </div>

      <!-- Port 443 HTTPS -->
      <div
        class={cn(
          'flex flex-col gap-2 rounded-[var(--radius-md)] border p-4 transition-colors',
          gatewayPorts.port443State === 'open' && 'border-success-border bg-success-bg/50',
          gatewayPorts.port443State === 'blocked' && 'border-danger-border bg-danger-bg/50',
          gatewayPorts.port443State === 'not_configured' && 'border-warning-border bg-warning-bg/50'
        )}
      >
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-lg font-bold text-foreground tabular-nums">443 / TCP</span>
          <Badge variant={getGatewayStateBadgeVariant(gatewayPorts.port443State)}>
            {getGatewayStateLabel(gatewayPorts.port443State)}
          </Badge>
        </div>
        <div class="text-xs text-secondary-fg">HTTPS {t('ports.gateway.label_secure')}</div>
        {#if gatewayPorts.port443State === 'not_configured' && gatewayPorts.port443ExternalOpen}
          <div class="text-[11px] font-medium text-warning-fg">
            {t('ports.gateway.external_open_hint')}
          </div>
        {/if}
      </div>
    </div>

    {#if externalConflicts.length > 0}
      <div
        role="alert"
        class="flex flex-col gap-3 rounded-[var(--radius-md)] border border-danger-border bg-danger-bg/60 p-3.5 text-xs"
      >
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div class="flex min-w-0 items-start gap-2.5">
            <Icon name="alert-triangle" size={16} class="mt-0.5 shrink-0 text-danger-fg" />
            <div class="flex min-w-0 flex-col gap-1">
              <div class="font-semibold text-danger-fg">
                {t('ports.gateway.external_conflict_title')}
              </div>
              <p class="m-0 text-secondary-fg">
                {t('ports.gateway.external_conflict_desc')}
              </p>
            </div>
          </div>
          <Button variant="secondary" size="sm" onclick={onOpenOsFirewall} class="shrink-0">
            <Icon name="external-link" size={13} />
            <span>{t('ports.gateway.open_os_firewall')}</span>
          </Button>
        </div>

        <div class="flex flex-col gap-1.5 pl-6">
          {#each externalConflicts as conflict (`${conflict.ports.join(',')}-${conflict.ruleName}`)}
            <div
              class="flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border/60 bg-background/80 px-2.5 py-1.5"
            >
              <Badge variant="danger" size="sm">:{conflict.ports.join(', :')}</Badge>
              <span class="font-medium text-foreground">{conflict.ruleName}</span>
              {#each conflict.profiles as prof (prof)}
                <Badge variant="neutral" size="sm">{getProfileShortLabel(prof)}</Badge>
              {/each}
              <span class="truncate font-mono text-[11px] text-muted-fg">
                {conflict.applicationPath
                  ? t('ports.gateway.external_rule_app', { app: conflict.applicationPath })
                  : t('ports.gateway.external_rule_all_apps')}
              </span>
            </div>
          {/each}
        </div>
      </div>
    {/if}

    <div
      class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-elevated/60 px-3.5 py-2.5 text-xs text-secondary-fg"
    >
      <Icon name="info" size={15} class="shrink-0 text-muted-fg" />
      <span>{t('ports.gateway.explanation')}</span>
    </div>
  </div>
</Card>
