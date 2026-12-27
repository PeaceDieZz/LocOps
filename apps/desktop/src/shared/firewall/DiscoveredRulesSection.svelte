<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Collapsible, cn } from '../ui';
  import type { DiscoveredFirewallRule } from '../../types/firewall';

  interface Props {
    open?: boolean;
    rules: DiscoveredFirewallRule[];
  }

  let { open = $bindable(false), rules }: Props = $props();
</script>

<Collapsible
  bind:open
  title={t('ports.discovered.title', { count: String(rules.length) })}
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
        {#each rules as osRule, idx (`${osRule.name}:${osRule.direction}:${osRule.action}:${idx}`)}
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
