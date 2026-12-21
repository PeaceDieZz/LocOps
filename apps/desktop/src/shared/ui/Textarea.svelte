<script lang="ts">
  import { cn } from './utils';

  interface Props {
    value?: string;
    label?: string;
    error?: string;
    helperText?: string;
    placeholder?: string;
    rows?: number;
    disabled?: boolean;
    readonly?: boolean;
    mono?: boolean;
    id?: string;
    testId?: string;
    class?: string;
    oninput?: (e: Event) => void;
    onchange?: (e: Event) => void;
  }

  let {
    value = $bindable(''),
    label,
    error,
    helperText,
    placeholder = '',
    rows = 4,
    disabled = false,
    readonly = false,
    mono = false,
    id,
    testId,
    class: className = '',
    oninput,
    onchange,
  }: Props = $props();

  const generatedId = $derived(
    id || (label ? `textarea-${label.toLowerCase().replace(/\s+/g, '-')}` : undefined)
  );
</script>

<div class={cn('flex w-full flex-col gap-1.5', className)}>
  {#if label}
    <label for={generatedId} class="select-none text-xs font-medium text-secondary-fg">
      {label}
    </label>
  {/if}

  <textarea
    id={generatedId}
    {rows}
    bind:value
    {placeholder}
    {disabled}
    {readonly}
    aria-invalid={!!error}
    data-testid={testId}
    class={cn(
      'w-full resize-y rounded-[var(--radius-sm)] border bg-background px-3 py-2 text-[13px] text-foreground placeholder:text-muted-fg transition-colors duration-150',
      'border-border hover:border-border-hover focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle',
      'disabled:cursor-not-allowed disabled:opacity-50',
      mono && 'font-mono text-xs leading-relaxed',
      error && 'border-danger-fg focus:border-danger-fg focus:ring-danger-bg'
    )}
    {oninput}
    {onchange}></textarea>

  {#if error}
    <span role="alert" class="text-xs text-danger-fg">{error}</span>
  {:else if helperText}
    <span class="text-xs text-muted-fg">{helperText}</span>
  {/if}
</div>
