<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Collapsible as BitsCollapsible } from 'bits-ui';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    open?: boolean;
    onOpenChange?: (open: boolean) => void;
    title: string;
    subtitle?: string;
    testId?: string;
    class?: string;
    badge?: Snippet;
    children?: Snippet;
  }

  let {
    open = $bindable(false),
    onOpenChange,
    title,
    subtitle,
    testId,
    class: className = '',
    badge,
    children,
  }: Props = $props();
</script>

<BitsCollapsible.Root
  bind:open
  {onOpenChange}
  class={cn('rounded-[var(--radius-md)] border border-border-subtle bg-surface', className)}
  data-testid={testId}
>
  <BitsCollapsible.Trigger
    type="button"
    class="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
  >
    <div class="flex min-w-0 items-center gap-2.5">
      <Icon
        name="chevron-right"
        size={15}
        class={cn(
          'shrink-0 text-muted-fg transition-transform duration-150',
          open && 'rotate-90 text-foreground'
        )}
      />
      <span class="truncate text-sm font-semibold text-foreground">{title}</span>
      {#if badge}
        {@render badge()}
      {/if}
    </div>
    {#if subtitle}
      <span class="hidden shrink-0 text-xs text-muted-fg sm:inline">{subtitle}</span>
    {/if}
  </BitsCollapsible.Trigger>

  <BitsCollapsible.Content class="border-t border-border-subtle px-4 py-3.5">
    {#if children}
      {@render children()}
    {/if}
  </BitsCollapsible.Content>
</BitsCollapsible.Root>
