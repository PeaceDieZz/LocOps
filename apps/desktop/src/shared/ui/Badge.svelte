<script lang="ts">
  import type { Snippet } from 'svelte';
  import { tv } from 'tailwind-variants';
  import type { BadgeVariant, BadgeSize } from '../../types/tokens';
  import { cn } from './utils';

  const badgeVariants = tv({
    base: 'inline-flex items-center justify-center gap-1.5 font-sans font-semibold leading-none whitespace-nowrap shrink-0 border select-none tabular-nums',
    variants: {
      variant: {
        neutral: 'bg-neutral-bg text-neutral-fg border-neutral-border',
        success: 'bg-success-bg text-success-fg border-success-border',
        warning: 'bg-warning-bg text-warning-fg border-warning-border',
        danger: 'bg-danger-bg text-danger-fg border-danger-border',
        info: 'bg-info-bg text-info-fg border-info-border',
      },
      size: {
        sm: 'h-5 px-2 text-[11px]',
        md: 'h-6 px-2.5 text-xs',
      },
      pill: {
        true: 'rounded-full',
        false: 'rounded-[var(--radius-sm)]',
      },
    },
    defaultVariants: {
      variant: 'neutral',
      size: 'sm',
      pill: false,
    },
  });

  interface Props {
    variant?: BadgeVariant;
    size?: BadgeSize;
    dot?: boolean;
    pill?: boolean;
    testId?: string;
    class?: string;
    children?: Snippet;
  }

  let {
    variant = 'neutral',
    size = 'sm',
    dot = false,
    pill = false,
    testId,
    class: className = '',
    children,
  }: Props = $props();
</script>

<span class={cn(badgeVariants({ variant, size, pill }), className)} data-testid={testId}>
  {#if dot}
    <span class="size-1.5 shrink-0 rounded-full bg-current" aria-hidden="true"></span>
  {/if}
  {#if children}
    {@render children()}
  {/if}
</span>
