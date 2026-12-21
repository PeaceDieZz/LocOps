<script lang="ts">
  import { cn } from './utils';

  interface Props {
    width?: string;
    height?: string;
    rounded?: string;
    class?: string;
    testId?: string;
  }

  let {
    width = '100%',
    height = '20px',
    rounded = 'var(--radius-sm, 6px)',
    class: className = '',
    testId,
  }: Props = $props();
</script>

<div
  class={cn('relative overflow-hidden bg-elevated', className)}
  style:width
  style:height
  style:border-radius={rounded}
  data-testid={testId}
  aria-hidden="true"
>
  <div
    class="animate-locops-shimmer absolute inset-0 bg-gradient-to-r from-transparent via-surface-hover/80 to-transparent"
  ></div>
</div>
