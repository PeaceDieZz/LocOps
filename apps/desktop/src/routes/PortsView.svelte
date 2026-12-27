<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import { Badge, Button, ConfirmModal, Icon, cn } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import {
    CONCRETE_FIREWALL_PROFILES,
    areProfileSetsEqual,
    firewallService,
    normalizeFirewallProfiles,
  } from '../shared/firewall/firewallService.svelte';
  import PortModal from '../shared/firewall/PortModal.svelte';
  import GatewayPortsCard from '../shared/firewall/GatewayPortsCard.svelte';
  import ManagedRulesTable from '../shared/firewall/ManagedRulesTable.svelte';
  import DiscoveredRulesSection from '../shared/firewall/DiscoveredRulesSection.svelte';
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
    <GatewayPortsCard
      gatewayPorts={firewallService.gatewayPorts}
      bind:selectedProfiles={selectedGatewayProfiles}
      {gatewayAllProfilesSelected}
      {gatewayProfileDirty}
      {gatewayBothOpen}
      {gatewayHasBlockedPort}
      {gatewayMissingRules}
      {gatewayHasExternalConflictWithAllow}
      {externalConflicts}
      isLoading={firewallService.isLoading}
      {getProfileShortLabel}
      {getGatewayStateBadgeVariant}
      {getGatewayStateLabel}
      onPrimaryAction={handlePrimaryGatewayAction}
      onApplyProfile={handleApplyGatewayProfile}
      onOpenOsFirewall={handleOpenOsFirewall}
    />

    <!-- Section 2: LocOps-Managed Rules Table -->
    <ManagedRulesTable
      managedRules={firewallService.managedRules}
      {filteredRules}
      bind:searchQuery
      bind:filterStatus
      {filterTabItems}
      isLoading={firewallService.isLoading}
      error={firewallService.error}
      {getProfileShortLabel}
      onCreateRule={openCreateModal}
      onEditRule={openEditModal}
      onDeleteRule={requestDeleteRule}
      onToggleRule={handleToggleRule}
      onNavigateToRoutes={navigateToRoutes}
    />

    <!-- Section 3: Discovered OS Rules (Collapsible) -->
    <DiscoveredRulesSection
      bind:open={showDiscoveredRules}
      rules={firewallService.discoveredRules}
    />
  </div>
</div>

<PortModal bind:open={isPortModalOpen} {ruleToEdit} />

{#if ruleToDelete}
  <ConfirmModal
    title={t('common.delete')}
    description={t('ports.confirm.delete', { port: String(ruleToDelete.port) })}
    loading={isDeletingRule}
    testId="delete-port-rule-modal"
    oncancel={cancelDeleteRule}
    onconfirm={confirmDeleteRule}
  />
{/if}
