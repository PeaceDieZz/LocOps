<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    Card,
    CopyButton,
    EmptyState,
    Icon,
    SearchInput,
    Skeleton,
    Switch,
    Tabs,
    Tooltip,
  } from '../ui';
  import { CONCRETE_FIREWALL_PROFILES, normalizeFirewallProfiles } from './firewallService.svelte';
  import type { FirewallProfile, ManagedFirewallRule } from '../../types/firewall';

  interface Props {
    managedRules: ManagedFirewallRule[];
    filteredRules: ManagedFirewallRule[];
    searchQuery?: string;
    filterStatus?: 'all' | 'allow' | 'block' | 'routed';
    filterTabItems: { id: string; label: string }[];
    isLoading: boolean;
    error: string | null;
    getProfileShortLabel: (profile: FirewallProfile) => string;
    onCreateRule: () => void;
    onEditRule: (rule: ManagedFirewallRule) => void;
    onDeleteRule: (rule: ManagedFirewallRule) => void;
    onToggleRule: (rule: ManagedFirewallRule) => void | Promise<void>;
    onNavigateToRoutes: () => void;
  }

  let {
    managedRules,
    filteredRules,
    searchQuery = $bindable(''),
    filterStatus = $bindable<'all' | 'allow' | 'block' | 'routed'>('all'),
    filterTabItems,
    isLoading,
    error,
    getProfileShortLabel,
    onCreateRule,
    onEditRule,
    onDeleteRule,
    onToggleRule,
    onNavigateToRoutes,
  }: Props = $props();
</script>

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
              {managedRules.length}
            </Badge>
          </div>
          <p class="m-0 text-[13px] text-secondary-fg">{t('ports.managed.subtitle')}</p>
        </div>

        <Button variant="soft" size="sm" onclick={onCreateRule}>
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

    {#if error}
      <div
        role="alert"
        class="rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-[13px] text-danger-fg"
      >
        {error}
      </div>
    {/if}

    {#if isLoading && managedRules.length === 0}
      <div class="flex flex-col gap-3 py-2" aria-busy="true">
        <Skeleton height="44px" />
        <Skeleton height="44px" />
        <Skeleton height="44px" />
      </div>
    {:else if managedRules.length === 0}
      <EmptyState
        title={t('ports.managed.empty_title')}
        description={t('ports.managed.empty_subtitle')}
        actionLabel={t('ports.button.open_port')}
        action={onCreateRule}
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
                        onclick={onNavigateToRoutes}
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
                        onchange={() => onToggleRule(rule)}
                      />
                    </Tooltip>
                    <div class="inline-flex items-center gap-0.5">
                      <Tooltip text={t('common.edit')}>
                        <Button
                          variant="ghost"
                          size="icon"
                          ariaLabel={t('common.edit')}
                          onclick={() => onEditRule(rule)}
                        >
                          <Icon name="edit" size={14} />
                        </Button>
                      </Tooltip>
                      <Tooltip text={t('common.delete')}>
                        <Button
                          variant="ghost"
                          size="icon"
                          ariaLabel={t('common.delete')}
                          onclick={() => onDeleteRule(rule)}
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
