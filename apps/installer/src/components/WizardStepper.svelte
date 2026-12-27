<script lang="ts">
  import { Check } from '@lucide/svelte';
  import type { StepperItem } from '../types/wizard';

  interface Props {
    steps: StepperItem[];
    currentStepId: string;
    allCompleted?: boolean;
    ariaLabel?: string;
  }

  let { steps, currentStepId, allCompleted = false, ariaLabel = 'Progress' }: Props = $props();

  const currentIndex = $derived.by(() => {
    const idx = steps.findIndex((s) => s.id === currentStepId);
    return idx >= 0 ? idx : 0;
  });
</script>

<nav
  aria-label={ariaLabel}
  class="flex shrink-0 items-center justify-between gap-2 border-b border-border-subtle/70 bg-canvas/55 px-5 py-2.5"
>
  {#each steps as item, idx (item.id)}
    {@const isDone = allCompleted || idx < currentIndex}
    {@const isActive = !allCompleted && idx === currentIndex}
    <div class="flex min-w-0 items-center gap-2">
      <div
        class="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold transition-colors {isDone
          ? 'border-success-border bg-success-bg text-success-fg'
          : isActive
            ? 'border-accent bg-accent text-accent-fg'
            : 'border-border bg-surface text-muted-fg'}"
      >
        {#if isDone}
          <Check class="h-3 w-3 stroke-[2.5]" />
        {:else}
          {idx + 1}
        {/if}
      </div>
      <span
        class="truncate text-xs font-medium transition-colors {isActive
          ? 'text-foreground'
          : isDone
            ? 'text-secondary-fg'
            : 'text-muted-fg'}"
      >
        {item.label}
      </span>
    </div>

    {#if idx < steps.length - 1}
      <div
        class="h-px min-w-3 flex-1 transition-colors {isDone
          ? 'bg-success-border'
          : 'bg-border-subtle'}"
      ></div>
    {/if}
  {/each}
</nav>
