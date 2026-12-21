<script lang="ts">
  import type { Snippet } from 'svelte';
  import Button from './Button.svelte';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    title: string;
    description?: string;
    actionLabel?: string;
    actionIcon?: string;
    testId?: string;
    class?: string;
    icon?: Snippet;
    action?: () => void;
    children?: Snippet;
  }

  let {
    title,
    description,
    actionLabel,
    actionIcon: _actionIcon,
    testId,
    class: className = '',
    icon,
    action,
    children,
  }: Props = $props();
</script>

<div
  class={cn(
    'flex flex-col items-center justify-center rounded-[var(--radius-md)] border border-dashed border-border bg-surface/60 px-6 py-10 text-center',
    className
  )}
  data-testid={testId}
>
  <div
    class="mb-3 flex size-11 items-center justify-center rounded-full border border-border-subtle bg-elevated text-muted-fg"
    aria-hidden="true"
  >
    {#if icon}
      {@render icon()}
    {:else}
      <Icon name="folder" size={20} strokeWidth={1.75} />
    {/if}
  </div>

  <h3 class="m-0 mb-1.5 text-[15px] font-semibold text-foreground">{title}</h3>

  {#if description}
    <p class="m-0 mb-5 max-w-[380px] text-[13px] leading-relaxed text-secondary-fg">
      {description}
    </p>
  {/if}

  {#if children}
    {@render children()}
  {:else if action && actionLabel}
    <Button variant="primary" size="md" onclick={action}>
      <Icon name="plus" size={14} />
      <span>{actionLabel}</span>
    </Button>
  {/if}
</div>
