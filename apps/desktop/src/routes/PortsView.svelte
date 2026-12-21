<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    Card,
    Collapsible,
    CopyButton,
    EmptyState,
    Icon,
    Modal,
    SearchInput,
    Skeleton,
    Switch,
    Tabs,
    Tooltip,
    cn,
  } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import {
    CONCRETE_FIREWALL_PROFILES,
    areProfileSetsEqual,
    firewallService,
    normalizeFirewallProfiles,
    toggleFirewallProfile,
  } from '../shared/firewall/firewallService.svelte';
  import PortModal from '../shared/firewall/PortModal.svelte';
  import type {
    FirewallAction,
    FirewallProfile,
    GatewayPortState,
    ManagedFirewallRule,
  } from '../types/firewall';

  let searchQuery = $state('');
  let filterStatus = $state<'all' | 'allow' | 'block' | 'routed'>('all');
  let isPortModalOpen = $state(false);
  let ruleToEdit = $state<ManagedFirewallRule | null>(null);
  let ruleToDelete = $state<ManagedFirewallRule | null>(null);
  let isDeletingRule = $state(false);
  let showDiscoveredRules = $state(false);
  let selectedGatewayProfiles = $state<FirewallProfile[]>(['Private']);
  let lastSyncedGatewayProfiles = $state<FirewallProfile[] | null>(null);

  const filterTabItems = $derived([
    { id: 'all', label: t('common.all') },
    { id: 'allow', label: t('ports.managed.filter_allowed') },
    { id: 'block', label: t('ports.managed.filter_blocked') },
    { id: 'routed', label: t('ports.managed.filter_routed') },
  ]);

  onMount(() => {
    void firewallService.init();
  });

  $effect(() => {
    const gp = firewallService.gatewayPorts;
    const hasRules = gp.port80RuleExists || gp.port443RuleExists;
    const resolved = normalizeFirewallProfiles(gp.profiles, gp.profile);
    untrack(() => {
      if (
        hasRules &&
        (!lastSyncedGatewayProfiles || !areProfileSetsEqual(resolved, lastSyncedGatewayProfiles))
      ) {
        selectedGatewayProfiles = resolved;
        lastSyncedGatewayProfiles = resolved;
      }
    });
  });

  const gatewayHasAnyRules = $derived(
    firewallService.gatewayPorts.port80RuleExists || firewallService.gatewayPorts.port443RuleExists
  );

  const gatewayHasBlockedPort = $derived(
    firewallService.gatewayPorts.port80State === 'blocked' ||
      firewallService.gatewayPorts.port443State === 'blocked'
  );

  const gatewayMissingRules = $derived(
    !firewallService.gatewayPorts.port80RuleExists ||
      !firewallService.gatewayPorts.port443RuleExists
  );

  const gatewayBothOpen = $derived(
    firewallService.gatewayPorts.port80State === 'open' &&
      firewallService.gatewayPorts.port443State === 'open'
  );

  const externalConflicts = $derived(firewallService.gatewayPorts.externalBlockingRules ?? []);

  const gatewayLocopsBlocked = $derived(
    firewallService.gatewayPorts.port80LocopsAction === 'Block' ||
      firewallService.gatewayPorts.port443LocopsAction === 'Block'
  );

  const gatewayHasExternalConflictWithAllow = $derived(
    externalConflicts.length > 0 && !gatewayLocopsBlocked && !gatewayMissingRules
  );

  const gatewayProfileDirty = $derived(
    gatewayHasAnyRules &&
      !areProfileSetsEqual(
        selectedGatewayProfiles,
        normalizeFirewallProfiles(
          firewallService.gatewayPorts.profiles,
          firewallService.gatewayPorts.profile
        )
      )
  );

  const gatewayAllProfilesSelected = $derived(
    selectedGatewayProfiles.length === CONCRETE_FIREWALL_PROFILES.length
  );

  function getProfileShortLabel(profile: FirewallProfile): string {
    switch (profile) {
      case 'Private':
        return t('firewall.profile.short_private');
      case 'Public':
        return t('firewall.profile.short_public');
      case 'Domain':
        return t('firewall.profile.short_domain');
      case 'Any':
        return t('firewall.profile.short_any');
    }
  }

  function getGatewayStateBadgeVariant(state: GatewayPortState): 'success' | 'danger' | 'warning' {
    switch (state) {
      case 'open':
        return 'success';
      case 'blocked':
        return 'danger';
      case 'not_configured':
        return 'warning';
    }
  }

  function getGatewayStateLabel(state: GatewayPortState): string {
    switch (state) {
      case 'open':
        return t('ports.gateway.status_open');
      case 'blocked':
        return t('ports.gateway.status_blocked');
      case 'not_configured':
        return t('ports.gateway.status_not_configured');
    }
  }

  async function handleRefresh(): Promise<void> {
    await firewallService.refresh();
    notificationService.info(t('ports.toast.refreshed'));
  }

  async function handlePrimaryGatewayAction(): Promise<void> {
    try {
      if ((gatewayHasBlockedPort || gatewayMissingRules) && !gatewayHasExternalConflictWithAllow) {
        await firewallService.openGatewayPorts(selectedGatewayProfiles);
        lastSyncedGatewayProfiles = [...selectedGatewayProfiles];
        notificationService.success(t('ports.toast.gateway_opened'));
      } else {
        await firewallService.closeGatewayPorts();
        notificationService.success(t('ports.toast.gateway_closed'));
      }
    } catch (err: unknown) {
      notificationService.error(t('ports.error.operationFailed'), formatAppError(err));
    }
  }

  async function handleApplyGatewayProfile(): Promise<void> {
    try {
      await firewallService.openGatewayPorts(selectedGatewayProfiles);
      lastSyncedGatewayProfiles = [...selectedGatewayProfiles];
      notificationService.success(t('ports.toast.gateway_opened'));
    } catch (err: unknown) {
      notificationService.error(t('ports.error.operationFailed'), formatAppError(err));
    }
  }

  async function handleOpenOsFirewall(): Promise<void> {
    try {
      await firewallService.openOsFirewallConsole();
    } catch (err: unknown) {
      notificationService.error(t('ports.error.operationFailed'), formatAppError(err));
    }
  }

  async function handleToggleRule(rule: ManagedFirewallRule): Promise<void> {
    const targetAction: FirewallAction = rule.action === 'Allow' ? 'Block' : 'Allow';
    try {
      await firewallService.toggleRuleAction(rule.ruleId, targetAction);
      notificationService.success(
        t('ports.toast.action_toggled', {
          port: String(rule.port),
          action:
            targetAction === 'Allow' ? t('firewall.action.allow') : t('firewall.action.block'),
        })
      );
    } catch (err: unknown) {
      notificationService.error(t('ports.error.operationFailed'), formatAppError(err));
    }
  }

  function requestDeleteRule(rule: ManagedFirewallRule): void {
    ruleToDelete = rule;
  }

  function cancelDeleteRule(): void {
    if (isDeletingRule) return;
    ruleToDelete = null;
  }

  async function confirmDeleteRule(): Promise<void> {
    if (!ruleToDelete) return;
    const rule = ruleToDelete;
    isDeletingRule = true;
    try {
      await firewallService.deleteRule(rule.ruleId);
      notificationService.success(t('ports.toast.rule_deleted', { port: String(rule.port) }));
      ruleToDelete = null;
    } catch (err: unknown) {
      notificationService.error(t('ports.error.operationFailed'), formatAppError(err));
    } finally {
      isDeletingRule = false;
    }
  }

  function openCreateModal(): void {
    ruleToEdit = null;
    isPortModalOpen = true;
  }

  function openEditModal(rule: ManagedFirewallRule): void {
    ruleToEdit = rule;
    isPortModalOpen = true;
  }

  function navigateToRoutes(): void {
    navigationStore.setView('routes');
  }

  const filteredRules = $derived.by(() => {
    let result = firewallService.managedRules;

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase().trim();
      result = result.filter(
        (r) =>
          String(r.port).includes(q) ||
          r.displayName.toLowerCase().includes(q) ||
          r.systemName.toLowerCase().includes(q) ||
          r.protocol.toLowerCase().includes(q) ||
          r.profile.toLowerCase().includes(q) ||
          normalizeFirewallProfiles(r.profiles, r.profile).some(
            (p) => p.toLowerCase().includes(q) || getProfileShortLabel(p).toLowerCase().includes(q)
          ) ||
          (r.routeDomain && r.routeDomain.toLowerCase().includes(q)) ||
          r.remoteIps.some((ip) => ip.toLowerCase().includes(q))
      );
    }

    if (filterStatus === 'allow') {
      result = result.filter((r) => r.action === 'Allow');
    } else if (filterStatus === 'block') {
      result = result.filter((r) => r.action === 'Block');
    } else if (filterStatus === 'routed') {
      result = result.filter((r) => r.routeId !== null || r.routeDomain !== null);
    }

    return result;
  });
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-ports"
  aria-labelledby="tab-ports"
>
  <div class="mx-auto flex max-w-[1160px] flex-col gap-6 pb-10">
    <!-- View Header -->
    <header
      class="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-4"
    >
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2.5">
          <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">{t('ports.title')}</h1>
          <Badge variant="neutral" size="sm" pill>
            {firewallService.managedRules.length}
          </Badge>
        </div>
        <p class="m-0 text-sm text-secondary-fg">{t('ports.description')}</p>
      </div>

      <div class="flex shrink-0 items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onclick={handleRefresh}
          disabled={firewallService.isLoading}
        >
          <Icon
            name="refresh-cw"
            size={13}
            class={cn(firewallService.isLoading && 'animate-spin')}
          />
          <span>{t('common.refresh')}</span>
        </Button>
      </div>
    </header>

    <!-- Section 1: Caddy Gateway Public Ports -->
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
                  {@const active = selectedGatewayProfiles.includes(prof)}
                  <button
                    type="button"
                    aria-pressed={active}
                    disabled={firewallService.isLoading}
                    onclick={() => {
                      selectedGatewayProfiles = toggleFirewallProfile(
                        selectedGatewayProfiles,
                        prof
                      );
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
                  disabled={firewallService.isLoading}
                  onclick={() => {
                    selectedGatewayProfiles = toggleFirewallProfile(selectedGatewayProfiles, 'Any');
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
              <Button
                variant="secondary"
                size="sm"
                onclick={handleApplyGatewayProfile}
                disabled={firewallService.isLoading}
              >
                {t('ports.gateway.apply_profile')}
              </Button>
            {/if}

            <Button
              variant={gatewayBothOpen ? 'secondary' : 'soft'}
              size="sm"
              onclick={handlePrimaryGatewayAction}
              disabled={firewallService.isLoading}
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
              firewallService.gatewayPorts.port80State === 'open' &&
                'border-success-border bg-success-bg/50',
              firewallService.gatewayPorts.port80State === 'blocked' &&
                'border-danger-border bg-danger-bg/50',
              firewallService.gatewayPorts.port80State === 'not_configured' &&
                'border-warning-border bg-warning-bg/50'
            )}
          >
            <div class="flex items-center justify-between gap-2">
              <span class="font-mono text-lg font-bold text-foreground tabular-nums">80 / TCP</span>
              <Badge
                variant={getGatewayStateBadgeVariant(firewallService.gatewayPorts.port80State)}
              >
                {getGatewayStateLabel(firewallService.gatewayPorts.port80State)}
              </Badge>
            </div>
            <div class="text-xs text-secondary-fg">HTTP {t('ports.gateway.label_web')}</div>
            {#if firewallService.gatewayPorts.port80State === 'not_configured' && firewallService.gatewayPorts.port80ExternalOpen}
              <div class="text-[11px] font-medium text-warning-fg">
                {t('ports.gateway.external_open_hint')}
              </div>
            {/if}
          </div>

          <!-- Port 443 HTTPS -->
          <div
            class={cn(
              'flex flex-col gap-2 rounded-[var(--radius-md)] border p-4 transition-colors',
              firewallService.gatewayPorts.port443State === 'open' &&
                'border-success-border bg-success-bg/50',
              firewallService.gatewayPorts.port443State === 'blocked' &&
                'border-danger-border bg-danger-bg/50',
              firewallService.gatewayPorts.port443State === 'not_configured' &&
                'border-warning-border bg-warning-bg/50'
            )}
          >
            <div class="flex items-center justify-between gap-2">
              <span class="font-mono text-lg font-bold text-foreground tabular-nums">
                443 / TCP
              </span>
              <Badge
                variant={getGatewayStateBadgeVariant(firewallService.gatewayPorts.port443State)}
              >
                {getGatewayStateLabel(firewallService.gatewayPorts.port443State)}
              </Badge>
            </div>
            <div class="text-xs text-secondary-fg">HTTPS {t('ports.gateway.label_secure')}</div>
            {#if firewallService.gatewayPorts.port443State === 'not_configured' && firewallService.gatewayPorts.port443ExternalOpen}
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
              <Button variant="secondary" size="sm" onclick={handleOpenOsFirewall} class="shrink-0">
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

    <!-- Section 2: LocOps-Managed Rules Table -->
    <Card>
      <div class="flex flex-col gap-4">
        <div class="flex flex-col gap-3">
          <div class="flex flex-wrap items-start justify-between gap-3">
            <div class="flex min-w-0 flex-col gap-0.5">
              <div class="flex items-center gap-2">
                <h2 class="m-0 text-base font-semibold text-foreground">
                  {t('ports.managed.title')}
                </h2>
                <Badge variant="neutral" size="sm" pill>
                  {firewallService.managedRules.length}
                </Badge>
              </div>
              <p class="m-0 text-[13px] text-secondary-fg">{t('ports.managed.subtitle')}</p>
            </div>

            <Button variant="soft" size="sm" onclick={openCreateModal}>
              <Icon name="plus" size={13} />
              <span>{t('ports.button.open_port')}</span>
            </Button>
          </div>

          <div class="flex flex-wrap items-center gap-2.5">
            <SearchInput
              bind:value={searchQuery}
              size="sm"
              placeholder={t('ports.managed.search_placeholder')}
              class="min-w-[220px] flex-1 max-w-[340px]"
            />
            <Tabs
              variant="segmented"
              size="sm"
              items={filterTabItems}
              activeId={filterStatus}
              onchange={(next) => {
                filterStatus = next as 'all' | 'allow' | 'block' | 'routed';
              }}
            />
          </div>
        </div>

        {#if firewallService.error}
          <div
            role="alert"
            class="rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-[13px] text-danger-fg"
          >
            {firewallService.error}
          </div>
        {/if}

        {#if firewallService.isLoading && firewallService.managedRules.length === 0}
          <div class="flex flex-col gap-3 py-2" aria-busy="true">
            <Skeleton height="44px" />
            <Skeleton height="44px" />
            <Skeleton height="44px" />
          </div>
        {:else if firewallService.managedRules.length === 0}
          <EmptyState
            title={t('ports.managed.empty_title')}
            description={t('ports.managed.empty_subtitle')}
            actionLabel={t('ports.button.open_port')}
            action={openCreateModal}
          >
            {#snippet icon()}
              <Icon name="shield" size={22} />
            {/snippet}
          </EmptyState>
        {:else if filteredRules.length === 0}
          <div
            class="flex flex-col items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-background px-5 py-8 text-center"
          >
            <p class="m-0 text-sm font-semibold text-foreground">
              {t('ports.managed.searchEmptyTitle')}
            </p>
            <p class="m-0 mb-2 text-[13px] text-muted-fg">
              {t('ports.managed.searchEmptyDesc')}
            </p>
            <Button
              variant="secondary"
              size="sm"
              onclick={() => {
                searchQuery = '';
                filterStatus = 'all';
              }}
            >
              {t('ports.managed.resetFilters')}
            </Button>
          </div>
        {:else}
          <div
            class="overflow-x-auto rounded-[var(--radius-md)] border border-border-subtle bg-background"
          >
            <table class="w-full border-separate border-spacing-0 text-left text-[13px]">
              <thead>
                <tr
                  class="bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] text-[11px] font-semibold tracking-wider text-muted-fg uppercase"
                >
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.port')}
                  </th>
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.direction')}
                  </th>
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.profile')}
                  </th>
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.name')}
                  </th>
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.associated_route')}
                  </th>
                  <th
                    class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3.5 py-2.5"
                  >
                    {t('ports.table.scope')}
                  </th>
                  <th
                    class="sticky right-0 z-20 w-px border-b border-l border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] px-3 py-2.5 text-right whitespace-nowrap shadow-[-6px_0_12px_-6px_rgba(0,0,0,0.28)]"
                  >
                    {t('common.actions')}
                  </th>
                </tr>
              </thead>
              <tbody>
                {#each filteredRules as rule (rule.ruleId)}
                  {@const ruleProfiles = normalizeFirewallProfiles(rule.profiles, rule.profile)}
                  <tr class="group bg-background transition-colors hover:bg-surface-hover">
                    <td
                      class="border-b border-border-subtle px-3.5 py-3 font-mono whitespace-nowrap tabular-nums group-last:border-b-0"
                    >
                      <span class="font-semibold text-foreground">{rule.port}</span>
                      <span class="ml-1 text-[11px] text-muted-fg">{rule.protocol}</span>
                    </td>

                    <td class="border-b border-border-subtle px-3.5 py-3 group-last:border-b-0">
                      <Badge variant="neutral">
                        {rule.direction === 'Inbound'
                          ? t('firewall.direction.inbound')
                          : t('firewall.direction.outbound')}
                      </Badge>
                    </td>

                    <td class="border-b border-border-subtle px-3.5 py-3 group-last:border-b-0">
                      {#if ruleProfiles.length === CONCRETE_FIREWALL_PROFILES.length}
                        <Badge variant="info">{t('firewall.profile.short_any')}</Badge>
                      {:else}
                        <div class="flex flex-wrap gap-1">
                          {#each ruleProfiles as prof (prof)}
                            <Badge variant="info">{getProfileShortLabel(prof)}</Badge>
                          {/each}
                        </div>
                      {/if}
                    </td>

                    <td
                      class="max-w-[260px] border-b border-border-subtle px-3.5 py-3 group-last:border-b-0"
                    >
                      <div class="truncate font-medium text-foreground">{rule.displayName}</div>
                      <div class="mt-0.5 flex min-w-0 items-center gap-1">
                        <Tooltip text={rule.systemName} class="min-w-0 max-w-[200px]">
                          <code class="truncate font-mono text-[11px] text-muted-fg">
                            {rule.systemName}
                          </code>
                        </Tooltip>
                        <CopyButton
                          text={rule.systemName}
                          title={t('ports.table.system_name_hint', { name: rule.systemName })}
                          size="sm"
                        />
                      </div>
                    </td>

                    <td
                      class="max-w-[210px] border-b border-border-subtle px-3.5 py-3 group-last:border-b-0"
                    >
                      {#if rule.routeDomain}
                        <Tooltip text={t('ports.table.go_to_route')}>
                          <button
                            type="button"
                            onclick={navigateToRoutes}
                            class="inline-flex max-w-full items-center gap-1.5 rounded-[var(--radius-xs)] border border-info-border bg-info-bg px-2 py-0.5 font-mono text-xs font-medium text-info-fg transition-opacity hover:opacity-85"
                          >
                            <Icon name="external-link" size={11} class="shrink-0" />
                            <span class="truncate">{rule.routeDomain}</span>
                          </button>
                        </Tooltip>
                      {:else}
                        <span class="text-xs text-muted-fg">{t('ports.table.standalone')}</span>
                      {/if}
                    </td>

                    <td
                      class="max-w-[230px] border-b border-border-subtle px-3.5 py-3 group-last:border-b-0"
                    >
                      {#if rule.remoteIps.length === 0}
                        <Badge variant="neutral">{t('firewall.scope.any')}</Badge>
                      {:else}
                        {@const ipsText = rule.remoteIps.join(', ')}
                        {#if rule.action === 'Block'}
                          <Tooltip text={t('ports.table.scopeBlockedTooltip', { ips: ipsText })}>
                            <Badge variant="neutral">
                              <span class="block max-w-[195px] truncate">{ipsText}</span>
                            </Badge>
                          </Tooltip>
                        {:else}
                          <Tooltip text={ipsText}>
                            <Badge variant="info">
                              <span class="block max-w-[195px] truncate">{ipsText}</span>
                            </Badge>
                          </Tooltip>
                        {/if}
                      {/if}
                    </td>

                    <td
                      class="sticky right-0 z-10 w-px border-b border-l border-border-subtle bg-background px-3 py-3 text-right whitespace-nowrap shadow-[-6px_0_12px_-6px_rgba(0,0,0,0.28)] transition-colors group-hover:bg-surface-hover group-last:border-b-0"
                    >
                      <div class="inline-flex items-center gap-2">
                        <Tooltip
                          text={rule.action === 'Allow'
                            ? t('firewall.action.allow')
                            : t('firewall.action.block')}
                        >
                          <Switch
                            tone="status"
                            size="sm"
                            ariaLabel={rule.action === 'Allow'
                              ? t('firewall.action.allow')
                              : t('firewall.action.block')}
                            checked={rule.action === 'Allow'}
                            onchange={() => handleToggleRule(rule)}
                          />
                        </Tooltip>
                        <div class="inline-flex items-center gap-0.5">
                          <Tooltip text={t('common.edit')}>
                            <Button
                              variant="ghost"
                              size="icon"
                              ariaLabel={t('common.edit')}
                              onclick={() => openEditModal(rule)}
                            >
                              <Icon name="edit" size={14} />
                            </Button>
                          </Tooltip>
                          <Tooltip text={t('common.delete')}>
                            <Button
                              variant="ghost"
                              size="icon"
                              ariaLabel={t('common.delete')}
                              onclick={() => requestDeleteRule(rule)}
                            >
                              <Icon name="trash" size={14} class="text-danger-fg" />
                            </Button>
                          </Tooltip>
                        </div>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </Card>

    <!-- Section 3: Discovered OS Rules (Collapsible) -->
    <Collapsible
      bind:open={showDiscoveredRules}
      title={t('ports.discovered.title', { count: String(firewallService.discoveredRules.length) })}
      subtitle={t('ports.discovered.hint')}
    >
      <div
        class="max-h-[360px] overflow-auto rounded-[var(--radius-sm)] border border-border-subtle bg-background"
      >
        <table class="w-full border-collapse text-left text-xs">
          <thead>
            <tr
              class="border-b border-border-subtle bg-[color-mix(in_srgb,var(--bg-canvas)_40%,var(--bg-primary))] text-[11px] font-semibold text-muted-fg uppercase"
            >
              <th class="px-3 py-2">{t('ports.table.name')}</th>
              <th class="px-3 py-2">{t('ports.table.direction')}</th>
              <th class="px-3 py-2">{t('ports.table.action')}</th>
              <th class="px-3 py-2">{t('ports.table.status')}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-border-subtle">
            {#each firewallService.discoveredRules as osRule, idx (`${osRule.name}:${osRule.direction}:${osRule.action}:${idx}`)}
              <tr class="hover:bg-surface-hover/40">
                <td class="px-3 py-2 font-mono text-foreground">{osRule.name}</td>
                <td class="px-3 py-2">
                  <Badge variant="neutral">
                    {osRule.direction === 'Inbound'
                      ? t('firewall.direction.inbound')
                      : t('firewall.direction.outbound')}
                  </Badge>
                </td>
                <td class="px-3 py-2">
                  <Badge variant={osRule.action === 'Allow' ? 'success' : 'neutral'}>
                    {osRule.action === 'Allow'
                      ? t('firewall.action.allow')
                      : t('firewall.action.block')}
                  </Badge>
                </td>
                <td class="px-3 py-2">
                  <span
                    class={cn(
                      'text-[11px] font-medium',
                      osRule.enabled ? 'text-success-fg' : 'text-muted-fg'
                    )}
                  >
                    {osRule.enabled ? t('common.enabled') : t('common.disabled')}
                  </span>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </Collapsible>
  </div>
</div>

<PortModal bind:open={isPortModalOpen} {ruleToEdit} />

{#if ruleToDelete}
  <Modal
    open={true}
    title={t('common.delete')}
    onclose={cancelDeleteRule}
    size="sm"
    testId="delete-port-rule-modal"
  >
    <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">
      {t('ports.confirm.delete', { port: String(ruleToDelete.port) })}
    </p>
    {#snippet footer()}
      <Button variant="secondary" onclick={cancelDeleteRule} disabled={isDeletingRule}>
        {t('common.cancel')}
      </Button>
      <Button variant="danger" onclick={confirmDeleteRule} loading={isDeletingRule}>
        {t('common.delete')}
      </Button>
    {/snippet}
  </Modal>
{/if}
