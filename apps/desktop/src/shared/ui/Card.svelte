<script lang="ts">
  import type { Snippet } from 'svelte';
  import { tv } from 'tailwind-variants';
  import type { CardVariant } from '../../types/tokens';
  import { cn } from './utils';

  const cardVariants = tv({
    base: 'flex flex-col rounded-[var(--radius-md)] border text-foreground transition-colors duration-150',
    variants: {
      variant: {
        default: 'bg-surface border-border-subtle',
        elevated: 'bg-elevated border-border shadow-[var(--shadow-sm)]',
        interactive:
          'bg-surface border-border-subtle cursor-pointer hover:bg-surface-hover hover:border-border focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  });

  interface Props {
    variant?: CardVariant;
    testId?: string;
    class?: string;
    onclick?: (e: MouseEvent | KeyboardEvent) => void;
    header?: Snippet;
    children?: Snippet;
    footer?: Snippet;
  }

  let {
    variant = 'default',
    testId,
    class: className = '',
    onclick,
    header,
    children,
    footer,
  }: Props = $props();

  const isInteractive = $derived(variant === 'interactive' || onclick !== undefined);
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div
  role={isInteractive ? 'button' : 'region'}
  tabindex={isInteractive ? 0 : undefined}
  class={cn(cardVariants({ variant: isInteractive ? 'interactive' : variant }), className)}
  data-testid={testId}
  {onclick}
  onkeydown={(e) => {
    if (isInteractive && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault();
      onclick?.(e);
    }
  }}
>
  {#if header}
    <div
      class="flex items-center justify-between gap-3 border-b border-border-subtle px-[var(--density-card-padding)] py-3"
    >
      {@render header()}
    </div>
  {/if}

  {#if children}
    <div class="p-[var(--density-card-padding)]">
      {@render children()}
    </div>
  {/if}

  {#if footer}
    <div
      class="flex items-center justify-end gap-2 border-t border-border-subtle bg-canvas/40 px-[var(--density-card-padding)] py-2.5"
    >
      {@render footer()}
    </div>
  {/if}
</div>
