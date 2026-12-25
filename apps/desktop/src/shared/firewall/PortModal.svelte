<script lang="ts">
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { Button, Icon, Modal, RadioGroup, Select, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import {
    CONCRETE_FIREWALL_PROFILES,
    firewallService,
    normalizeFirewallProfiles,
    toLegacyFirewallProfile,
    toggleFirewallProfile,
  } from './firewallService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import type {
    CreateFirewallRulePayload,
    FirewallAction,
    FirewallProfile,
    ManagedFirewallRule,
    RuleDirection,
    TransportProtocol,
  } from '../../types/firewall';
  import type { Route } from '../../types/route';

  interface Props {
    open?: boolean;
    ruleToEdit?: ManagedFirewallRule | null;
    onsaved?: (rule: ManagedFirewallRule) => void;
    onclose?: () => void;
  }

  let { open = $bindable(false), ruleToEdit = null, onsaved, onclose }: Props = $props();

  let routes = $state<Route[]>([]);
  let port = $state(8080);
  let protocol = $state<TransportProtocol>('TCP');
  let action = $state<FirewallAction>('Allow');
  let direction = $state<RuleDirection>('Inbound');
  let profiles = $state<FirewallProfile[]>(['Private']);
  let displayName = $state('');
  let selectedRouteId = $state<string>('');
  let scopeType = $state<'any' | 'custom'>('any');
  let customIps = $state('');

  let isSubmitting = $state(false);
  let validationError = $state<string | null>(null);

  const isEditing = $derived(ruleToEdit !== null);

  const allProfilesSelected = $derived(profiles.length === CONCRETE_FIREWALL_PROFILES.length);

  function getProfileChipLabel(prof: FirewallProfile): string {
    switch (prof) {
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

  const routeItems = $derived([
    { value: '', label: t('firewall.field.no_route') },
    ...routes.map((r) => ({
      value: r.id,
      label: `${r.domain} → ${r.target.host}:${r.target.port}`,
    })),
  ]);

  const scopeItems = $derived([
    { value: 'any', label: t('firewall.scope.any') },
    { value: 'custom', label: t('firewall.scope.custom') },
  ]);

  $effect(() => {
    if (open) {
      loadRoutes();
      if (ruleToEdit) {
        port = ruleToEdit.port;
        protocol = ruleToEdit.protocol;
        action = ruleToEdit.action;
        direction = ruleToEdit.direction;
        profiles = normalizeFirewallProfiles(ruleToEdit.profiles, ruleToEdit.profile);
        displayName = ruleToEdit.displayName;
        selectedRouteId = ruleToEdit.routeId || '';
        if (ruleToEdit.remoteIps.length > 0) {
          scopeType = 'custom';
          customIps = ruleToEdit.remoteIps.join(', ');
        } else {
          scopeType = 'any';
          customIps = '';
        }
      } else {
        port = 8080;
        protocol = 'TCP';
        action = 'Allow';
        direction = 'Inbound';
        profiles = ['Private'];
        displayName = '';
        selectedRouteId = '';
        scopeType = 'any';
        customIps = '';
      }
      validationError = null;
    }
  });

  async function loadRoutes(): Promise<void> {
    try {
      routes = await routeService.listRoutes();
    } catch {
      routes = [];
    }
  }

  function validate(): boolean {
    if (port <= 0 || port > 65535) {
      validationError = t('firewall.validation.invalid_port');
      return false;
    }
    if (!displayName.trim()) {
      validationError = t('firewall.validation.name_required');
      return false;
    }
    if (scopeType === 'custom' && !customIps.trim()) {
      validationError = t('firewall.validation.ips_required');
      return false;
    }
    validationError = null;
    return true;
  }

  async function handleSave(): Promise<void> {
    if (!validate()) return;
    isSubmitting = true;

    try {
      const parsedIps =
        scopeType === 'custom'
          ? customIps
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];

      const ruleId = ruleToEdit
        ? ruleToEdit.ruleId
        : selectedRouteId
          ? `route-${selectedRouteId}-${port}`
          : `port-${port}-${protocol.toLowerCase()}`;

      const normalizedProfiles = normalizeFirewallProfiles(profiles);
      const payload: CreateFirewallRulePayload = {
        ruleId,
        displayName: displayName.trim(),
        direction,
        action,
        protocol,
        port,
        profile: toLegacyFirewallProfile(normalizedProfiles),
        profiles: normalizedProfiles,
        remoteIps: parsedIps,
        routeId: selectedRouteId || null,
      };

      const saved = await firewallService.applyRule(payload);

      notificationService.success(
        t(isEditing ? 'firewall.toast.rule_updated' : 'firewall.toast.rule_created', {
          port: String(port),
        })
      );

      onsaved?.(saved);
      open = false;
      onclose?.();
    } catch (err: unknown) {
      const message = formatAppError(err);
      validationError = message;
      notificationService.error(t('ports.error.operationFailed'), message);
    } finally {
      isSubmitting = false;
    }
  }

  function handleCancel(): void {
    open = false;
    onclose?.();
  }
</script>

<Modal
  bind:open
  title={isEditing ? t('firewall.modal.edit_title') : t('firewall.modal.create_title')}
  description={t('firewall.modal.description')}
  size="md"
  testId="port-modal"
>
  <div class="flex flex-col gap-3.5">
    {#if validationError}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={15} class="shrink-0" />
        <span>{validationError}</span>
      </div>
    {/if}

    <!-- Port & Protocol -->
    <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
      <div class="flex flex-col gap-1.5">
        <label
          for="fw-port"
          class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase"
        >
          {t('firewall.field.port')}
        </label>
        <input
          id="fw-port"
          type="number"
          min="1"
          max="65535"
          bind:value={port}
          placeholder="8080"
          disabled={isEditing}
          class="h-[var(--density-control-height)] w-full rounded-[var(--radius-sm)] border border-border bg-background px-3 font-mono text-[13px] text-foreground tabular-nums focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle disabled:opacity-50"
        />
      </div>

      <div class="flex flex-col gap-1.5">
        <span class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase">
          {t('firewall.field.protocol')}
        </span>
        <div
          id="fw-proto"
          role="group"
          aria-label={t('firewall.field.protocol')}
          class="grid h-[var(--density-control-height)] grid-cols-2 gap-1 rounded-[var(--radius-sm)] border border-border bg-background p-1"
        >
          <button
            type="button"
            aria-pressed={protocol === 'TCP'}
            onclick={() => (protocol = 'TCP')}
            class={cn(
              'rounded-[4px] font-mono text-xs font-semibold transition-colors',
              protocol === 'TCP'
                ? 'bg-accent text-accent-fg shadow-2xs'
                : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            TCP
          </button>
          <button
            type="button"
            aria-pressed={protocol === 'UDP'}
            onclick={() => (protocol = 'UDP')}
            class={cn(
              'rounded-[4px] font-mono text-xs font-semibold transition-colors',
              protocol === 'UDP'
                ? 'bg-accent text-accent-fg shadow-2xs'
                : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            UDP
          </button>
        </div>
      </div>
    </div>

    <!-- Name & Network Profile -->
    <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-[1.1fr_1fr]">
      <div class="flex flex-col gap-1.5">
        <label
          for="fw-name"
          class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase"
        >
          {t('firewall.field.display_name')}
        </label>
        <input
          id="fw-name"
          type="text"
          bind:value={displayName}
          placeholder={t('firewall.field.display_name_placeholder')}
          class="h-[var(--density-control-height)] w-full rounded-[var(--radius-sm)] border border-border bg-background px-3 text-[13px] text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle"
        />
      </div>

      <div class="flex flex-col gap-1.5">
        <span class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase">
          {t('firewall.profile.label')}
        </span>
        <div
          id="fw-profile"
          role="group"
          aria-label={t('firewall.profile.label')}
          class="flex h-[var(--density-control-height)] items-center gap-1 rounded-[var(--radius-sm)] border border-border bg-background p-1"
        >
          {#each CONCRETE_FIREWALL_PROFILES as prof (prof)}
            {@const active = profiles.includes(prof)}
            <button
              type="button"
              aria-pressed={active}
              onclick={() => {
                profiles = toggleFirewallProfile(profiles, prof);
              }}
              class={cn(
                'flex-1 rounded-[4px] px-1.5 py-1 text-xs font-semibold transition-colors',
                active
                  ? 'bg-accent text-accent-fg shadow-2xs'
                  : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
              )}
            >
              {getProfileChipLabel(prof)}
            </button>
          {/each}
          <button
            type="button"
            aria-pressed={allProfilesSelected}
            onclick={() => {
              profiles = toggleFirewallProfile(profiles, 'Any');
            }}
            class={cn(
              'rounded-[4px] border-l border-border-subtle px-2 py-1 text-xs font-semibold transition-colors',
              allProfilesSelected
                ? 'bg-accent text-accent-fg shadow-2xs'
                : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            {t('firewall.profile.short_any')}
          </button>
        </div>
      </div>
    </div>

    <!-- Action & Direction -->
    <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
      <div class="flex flex-col gap-1.5">
        <span class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase">
          {t('firewall.field.action')}
        </span>
        <div
          id="fw-action"
          role="group"
          aria-label={t('firewall.field.action')}
          class="grid h-[var(--density-control-height)] grid-cols-2 gap-1 rounded-[var(--radius-sm)] border border-border bg-background p-1"
        >
          <button
            type="button"
            aria-pressed={action === 'Allow'}
            onclick={() => (action = 'Allow')}
            class={cn(
              'rounded-[4px] border text-xs font-semibold transition-colors',
              action === 'Allow'
                ? 'border-success-border bg-success-bg text-success-fg'
                : 'border-transparent text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            {t('firewall.action.allow')}
          </button>
          <button
            type="button"
            aria-pressed={action === 'Block'}
            onclick={() => (action = 'Block')}
            class={cn(
              'rounded-[4px] border text-xs font-semibold transition-colors',
              action === 'Block'
                ? 'border-danger-border bg-danger-bg text-danger-fg'
                : 'border-transparent text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            {t('firewall.action.block')}
          </button>
        </div>
      </div>

      <div class="flex flex-col gap-1.5">
        <span class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase">
          {t('firewall.field.direction')}
        </span>
        <div
          id="fw-dir"
          role="group"
          aria-label={t('firewall.field.direction')}
          class="grid h-[var(--density-control-height)] grid-cols-2 gap-1 rounded-[var(--radius-sm)] border border-border bg-background p-1"
        >
          <button
            type="button"
            aria-pressed={direction === 'Inbound'}
            onclick={() => (direction = 'Inbound')}
            class={cn(
              'rounded-[4px] text-xs font-semibold transition-colors',
              direction === 'Inbound'
                ? 'bg-accent text-accent-fg shadow-2xs'
                : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            {t('firewall.direction.inbound')}
          </button>
          <button
            type="button"
            aria-pressed={direction === 'Outbound'}
            onclick={() => (direction = 'Outbound')}
            class={cn(
              'rounded-[4px] text-xs font-semibold transition-colors',
              direction === 'Outbound'
                ? 'bg-accent text-accent-fg shadow-2xs'
                : 'text-muted-fg hover:bg-surface-hover hover:text-foreground'
            )}
          >
            {t('firewall.direction.outbound')}
          </button>
        </div>
      </div>
    </div>

    <!-- Route Association -->
    {#if routes.length > 0}
      <div class="flex flex-col gap-1.5">
        <label
          for="fw-route"
          class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase"
        >
          {t('firewall.field.associated_route')}
        </label>
        <Select id="fw-route" items={routeItems} bind:value={selectedRouteId} />
      </div>
    {/if}

    <!-- Remote IP Scope -->
    <div
      class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5"
    >
      <div class="text-[11px] font-semibold tracking-wider text-secondary-fg uppercase">
        {t('firewall.field.scope')}
      </div>
      <RadioGroup
        items={scopeItems}
        value={scopeType}
        onchange={(next) => {
          scopeType = next as 'any' | 'custom';
        }}
      />

      {#if scopeType === 'custom'}
        <div class="flex flex-col gap-1">
          <input
            type="text"
            bind:value={customIps}
            placeholder="192.168.1.0/24, 10.0.0.1, ::1"
            class="h-[var(--density-control-height)] w-full rounded-[var(--radius-sm)] border border-border bg-background px-3 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle"
          />
          <div class="text-[11px] text-muted-fg">{t('firewall.scope.custom_hint')}</div>
          {#if action === 'Block'}
            <div class="text-[11px] font-medium text-warning-fg">
              {t('firewall.scope.blockOverrideHint')}
            </div>
          {/if}
        </div>
      {/if}
    </div>
  </div>

  {#snippet footer()}
    <Button variant="ghost" onclick={handleCancel} disabled={isSubmitting}>
      {t('common.cancel')}
    </Button>
    <Button variant="primary" loading={isSubmitting} onclick={handleSave} disabled={isSubmitting}>
      {isSubmitting
        ? t('common.saving')
        : isEditing
          ? t('common.save')
          : t('firewall.button.create_rule')}
    </Button>
  {/snippet}
</Modal>
