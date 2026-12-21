<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Tooltip as BitsTooltip } from 'bits-ui';
  import { cn } from './utils';

  interface Props {
    text: string;
    position?: 'top' | 'bottom' | 'left' | 'right';
    delayMs?: number;
    class?: string;
    children?: Snippet;
  }

  let { text, position = 'top', delayMs = 200, class: className = '', children }: Props = $props();
</script>

<BitsTooltip.Root delayDuration={delayMs}>
  <BitsTooltip.Trigger>
    {#snippet child({ props })}
      <span {...props} class={cn('inline-flex items-center', className)}>
        {@render children?.()}
      </span>
    {/snippet}
  </BitsTooltip.Trigger>

  <BitsTooltip.Portal>
    <BitsTooltip.Content
      side={position}
      sideOffset={6}
      class="z-[1250] max-w-xs break-words rounded-[var(--radius-sm)] border border-border bg-elevated px-2.5 py-1.5 text-center text-[11px] font-medium leading-snug text-foreground shadow-[var(--shadow-md)] animate-locops-popover"
    >
      {text}
    </BitsTooltip.Content>
  </BitsTooltip.Portal>
</BitsTooltip.Root>
