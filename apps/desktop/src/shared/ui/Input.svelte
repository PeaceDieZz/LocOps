<script lang="ts">
  import { cn } from './utils';

  interface Props {
    value?: string;
    label?: string;
    error?: string;
    helperText?: string;
    placeholder?: string;
    disabled?: boolean;
    readonly?: boolean;
    mono?: boolean;
    type?: string;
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
    disabled = false,
    readonly = false,
    mono = false,
    type = 'text',
    id,
    testId,
    class: className = '',
    oninput,
    onchange,
  }: Props = $props();

  const generatedId = $derived(
    id || (label ? `input-${label.toLowerCase().replace(/\s+/g, '-')}` : undefined)
  );
</script>

<div class={cn('flex w-full flex-col gap-1.5', className)}>
  {#if label}
    <label
      for={generatedId}
      class="select-none text-xs font-medium tracking-wide text-secondary-fg"
    >
      {label}
    </label>
  {/if}

  <input
    id={generatedId}
    {type}
    bind:value
    {placeholder}
    {disabled}
    {readonly}
    aria-invalid={!!error}
    aria-describedby={error
      ? `${generatedId}-error`
      : helperText
        ? `${generatedId}-helper`
        : undefined}
    data-testid={testId}
    class={cn(
      'h-[var(--density-control-height)] w-full rounded-[var(--radius-sm)] border bg-background px-3 text-[13px] text-foreground placeholder:text-muted-fg transition-colors duration-150',
      'border-border hover:border-border-hover focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle',
      'disabled:cursor-not-allowed disabled:opacity-50 read-only:bg-surface/60',
      mono && 'font-mono',
      error && 'border-danger-fg focus:border-danger-fg focus:ring-danger-bg'
    )}
    {oninput}
    {onchange}
  />

  {#if error}
    <span id={`${generatedId}-error`} role="alert" class="text-xs text-danger-fg">
      {error}
    </span>
  {:else if helperText}
    <span id={`${generatedId}-helper`} class="text-xs text-muted-fg">
      {helperText}
    </span>
  {/if}
</div>
