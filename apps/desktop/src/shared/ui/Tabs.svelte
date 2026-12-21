<script lang="ts">
  import { Tabs as BitsTabs } from 'bits-ui';
  import type { TabItem } from '../../types/tokens';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    items: TabItem[];
    activeId?: string;
    variant?: 'segmented' | 'underline';
    size?: 'sm' | 'md';
    ariaLabel?: string;
    testId?: string;
    class?: string;
    onchange?: (id: string) => void;
  }

  let {
    items,
    activeId = $bindable(items[0]?.id ?? ''),
    variant = 'segmented',
    size = 'md',
    ariaLabel = 'Navigation Tabs',
    testId,
    class: className = '',
    onchange,
  }: Props = $props();
</script>

<BitsTabs.Root
  bind:value={activeId}
  onValueChange={(next) => onchange?.(next)}
  class={cn('w-fit', className)}
>
  <BitsTabs.List
    aria-label={ariaLabel}
    data-testid={testId}
    class={cn(
      'inline-flex items-center select-none',
      variant === 'segmented'
        ? [
            'gap-0.5 rounded-[var(--radius-sm)] border border-border bg-background p-0.5',
            size === 'sm'
              ? 'h-[var(--density-control-height-sm)]'
              : 'h-[var(--density-control-height)]',
          ]
        : 'gap-1 border-b border-border-subtle'
    )}
  >
    {#each items as item (item.id)}
      <BitsTabs.Trigger
        value={item.id}
        id="tab-{item.id}"
        disabled={item.disabled}
        data-testid="tab-{item.id}"
        class={cn(
          'inline-flex items-center gap-1.5 whitespace-nowrap font-sans font-medium transition-all duration-150',
          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          'disabled:pointer-events-none disabled:opacity-40',
          variant === 'segmented'
            ? [
                'h-full rounded-[4px] px-2.5 text-xs text-muted-fg hover:text-foreground',
                'data-[state=active]:bg-surface-hover data-[state=active]:text-foreground data-[state=active]:shadow-xs',
              ]
            : [
                '-mb-px border-b-2 border-transparent px-3 py-2 text-[13px] text-muted-fg hover:text-foreground',
                'data-[state=active]:border-accent data-[state=active]:text-foreground',
              ]
        )}
      >
        {#if item.icon}
          <Icon name={item.icon} size={13} class="shrink-0" />
        {/if}
        <span>{item.label}</span>
        {#if typeof item.count === 'number'}
          <span
            class="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-surface-active px-1.5 font-mono text-[10px] font-semibold text-secondary-fg"
          >
            {item.count}
          </span>
        {/if}
      </BitsTabs.Trigger>
    {/each}
  </BitsTabs.List>
</BitsTabs.Root>
