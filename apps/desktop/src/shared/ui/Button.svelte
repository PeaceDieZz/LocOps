<script lang="ts">
  import type { Snippet } from 'svelte';
  import { tv } from 'tailwind-variants';
  import type { ButtonVariant, ButtonSize } from '../../types/tokens';
  import { cn } from './utils';

  const buttonVariants = tv({
    base: [
      'inline-flex items-center justify-center gap-1.5 font-sans font-medium whitespace-nowrap shrink-0',
      'rounded-[var(--radius-sm)] border transition-all duration-150 ease-out select-none',
      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background',
      'disabled:opacity-50 disabled:pointer-events-none',
    ],
    variants: {
      variant: {
        primary:
          'bg-accent/90 text-accent-fg border-accent hover:bg-accent hover:border-accent-hover active:bg-accent-active',
        soft: 'bg-accent-subtle text-foreground border-accent/35 hover:bg-accent/20 hover:border-accent/55',
        secondary:
          'bg-surface-hover text-foreground border-border hover:bg-surface-active hover:border-border-hover',
        outline:
          'bg-transparent text-foreground border-border hover:bg-surface-hover hover:border-border-hover',
        ghost:
          'bg-transparent text-secondary-fg border-transparent hover:bg-surface-hover hover:text-foreground',
        danger:
          'bg-danger-bg text-danger-fg border-danger-border hover:bg-danger-fg hover:text-accent-fg hover:border-danger-fg',
      },
      size: {
        sm: 'h-[var(--density-control-height-sm)] px-2.5 text-xs',
        md: 'h-[var(--density-control-height)] px-3.5 text-[13px]',
        lg: 'h-[var(--density-control-height-lg)] px-4 text-sm',
        icon: 'h-[var(--density-control-height-sm)] w-[var(--density-control-height-sm)] p-0',
      },
    },
    defaultVariants: {
      variant: 'secondary',
      size: 'md',
    },
  });

  interface Props {
    variant?: ButtonVariant;
    size?: ButtonSize;
    disabled?: boolean;
    loading?: boolean;
    type?: 'button' | 'submit' | 'reset';
    ariaLabel?: string;
    testId?: string;
    class?: string;
    onclick?: (e: MouseEvent) => void;
    children?: Snippet;
  }

  let {
    variant = 'secondary',
    size = 'md',
    disabled = false,
    loading = false,
    type = 'button',
    ariaLabel,
    testId,
    class: className = '',
    onclick,
    children,
  }: Props = $props();

  function handleClick(e: MouseEvent): void {
    if (disabled || loading) {
      e.preventDefault();
      return;
    }
    onclick?.(e);
  }
</script>

<button
  {type}
  class={cn(
    buttonVariants({ variant, size }),
    loading && 'cursor-wait',
    loading && size !== 'icon' && '[&>svg:first-of-type]:hidden',
    className
  )}
  disabled={disabled || loading}
  aria-busy={loading}
  aria-label={ariaLabel}
  data-testid={testId}
  onclick={handleClick}
>
  {#if loading}
    <span
      class="inline-block size-3.5 shrink-0 animate-spin rounded-full border-2 border-current border-r-transparent"
      aria-hidden="true"
    ></span>
  {/if}
  {#if children && !(loading && size === 'icon')}
    {@render children()}
  {/if}
</button>
