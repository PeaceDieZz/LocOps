<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    value?: string;
    placeholder?: string;
    ariaLabel?: string;
    shortcutHint?: string;
    size?: 'sm' | 'md';
    testId?: string;
    class?: string;
    oninput?: (value: string) => void;
  }

  let {
    value = $bindable(''),
    placeholder = t('common.search'),
    ariaLabel = t('common.search'),
    shortcutHint,
    size = 'md',
    testId,
    class: className = '',
    oninput,
  }: Props = $props();

  let inputEl: HTMLInputElement | null = null;

  function handleInput(e: Event): void {
    const target = e.target as HTMLInputElement;
    value = target.value;
    oninput?.(value);
  }

  function handleClear(): void {
    value = '';
    oninput?.('');
    inputEl?.focus();
  }
</script>

<div
  class={cn(
    'relative inline-flex w-60 max-w-full items-center gap-2 rounded-[var(--radius-sm)] border border-border bg-background transition-colors duration-150',
    size === 'sm'
      ? 'h-[var(--density-control-height-sm)] px-2'
      : 'h-[var(--density-control-height)] px-2.5',
    'hover:border-border-hover focus-within:border-accent focus-within:ring-2 focus-within:ring-accent-subtle',
    className
  )}
>
  <Icon name="search" size={size === 'sm' ? 13 : 14} class="shrink-0 text-muted-fg" />

  <input
    bind:this={inputEl}
    type="text"
    {value}
    {placeholder}
    aria-label={ariaLabel}
    oninput={handleInput}
    data-testid={testId}
    class={cn(
      'min-w-0 flex-1 border-0 bg-transparent p-0 text-foreground placeholder:text-muted-fg focus:outline-none',
      size === 'sm' ? 'text-xs' : 'text-[13px]'
    )}
  />

  {#if value.length > 0}
    <button
      type="button"
      class="inline-flex size-4 shrink-0 items-center justify-center rounded-full bg-surface-active text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground"
      onclick={handleClear}
      aria-label={t('common.clearSearch')}
    >
      <Icon name="x" size={10} />
    </button>
  {:else if shortcutHint}
    <kbd
      class="pointer-events-none inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-[4px] border border-border-subtle bg-surface px-1 font-mono text-[10px] font-medium text-muted-fg"
      aria-hidden="true"
    >
      {shortcutHint}
    </kbd>
  {/if}
</div>
