<script lang="ts">
  import { RadioGroup as BitsRadioGroup, useId } from 'bits-ui';
  import type { RadioOption } from '../../types/tokens';
  import { cn } from './utils';

  interface Props {
    value?: string;
    items: RadioOption[];
    variant?: 'inline' | 'cards';
    indicator?: 'dot' | 'bar';
    ariaLabel?: string;
    disabled?: boolean;
    testId?: string;
    class?: string;
    onchange?: (value: string) => void;
  }

  let {
    value = $bindable(''),
    items,
    variant = 'inline',
    indicator = 'dot',
    ariaLabel,
    disabled = false,
    testId,
    class: className = '',
    onchange,
  }: Props = $props();

  const groupUid = useId();
</script>

<BitsRadioGroup.Root
  bind:value
  {disabled}
  aria-label={ariaLabel}
  onValueChange={(v) => onchange?.(v)}
  data-testid={testId}
  class={cn(
    variant === 'cards'
      ? 'grid grid-cols-1 gap-2.5 sm:grid-cols-2'
      : 'flex flex-wrap items-center gap-4',
    className
  )}
>
  {#each items as item (item.value)}
    {@const itemId = `${groupUid}-${item.value}`}
    {#if variant === 'cards' && indicator === 'bar'}
      <BitsRadioGroup.Item
        id={itemId}
        value={item.value}
        disabled={disabled || item.disabled}
        class={cn(
          'flex cursor-pointer items-stretch gap-3 rounded-[var(--radius-md)] border p-3.5 text-left transition-colors duration-150',
          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          'data-[state=checked]:border-accent data-[state=checked]:bg-accent-subtle/40',
          'data-[state=unchecked]:border-border-subtle data-[state=unchecked]:bg-surface data-[state=unchecked]:hover:border-border data-[state=unchecked]:hover:bg-surface-hover',
          (disabled || item.disabled) && 'cursor-not-allowed opacity-50'
        )}
      >
        {#snippet children({ checked })}
          <span
            aria-hidden="true"
            class={cn(
              'my-0.5 w-1.5 shrink-0 self-stretch rounded-full transition-colors duration-150',
              checked ? 'bg-accent' : 'bg-border-subtle/80'
            )}
          ></span>
          <span class="flex flex-col gap-0.5">
            <span class="text-[13px] font-semibold text-foreground">{item.label}</span>
            {#if item.description}
              <span class="text-xs leading-relaxed text-muted-fg">{item.description}</span>
            {/if}
          </span>
        {/snippet}
      </BitsRadioGroup.Item>
    {:else if variant === 'cards'}
      <label
        for={itemId}
        class={cn(
          'flex cursor-pointer gap-3 rounded-[var(--radius-md)] border p-3.5 transition-colors duration-150',
          item.description ? 'items-start' : 'items-center',
          value === item.value
            ? 'border-accent bg-accent-subtle/40'
            : 'border-border-subtle bg-surface hover:border-border hover:bg-surface-hover',
          (disabled || item.disabled) && 'cursor-not-allowed opacity-50'
        )}
      >
        <BitsRadioGroup.Item
          id={itemId}
          value={item.value}
          disabled={disabled || item.disabled}
          class={cn(
            'inline-flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors',
            item.description && 'mt-0.5',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            'data-[state=checked]:border-accent data-[state=checked]:bg-accent',
            'data-[state=unchecked]:border-border data-[state=unchecked]:bg-background'
          )}
        >
          {#snippet children({ checked })}
            {#if checked}
              <span class="size-1.5 rounded-full bg-accent-fg"></span>
            {/if}
          {/snippet}
        </BitsRadioGroup.Item>
        <span class="flex flex-col gap-0.5">
          <span class="text-[13px] font-semibold text-foreground">{item.label}</span>
          {#if item.description}
            <span class="text-xs leading-relaxed text-muted-fg">{item.description}</span>
          {/if}
        </span>
      </label>
    {:else}
      <div class="inline-flex items-center gap-2">
        <BitsRadioGroup.Item
          id={itemId}
          value={item.value}
          disabled={disabled || item.disabled}
          class={cn(
            'inline-flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            'data-[state=checked]:border-accent data-[state=checked]:bg-accent',
            'data-[state=unchecked]:border-border data-[state=unchecked]:bg-background data-[state=unchecked]:hover:border-border-hover'
          )}
        >
          {#snippet children({ checked })}
            {#if checked}
              <span class="size-1.5 rounded-full bg-accent-fg"></span>
            {/if}
          {/snippet}
        </BitsRadioGroup.Item>
        <label
          for={itemId}
          class={cn(
            'cursor-pointer select-none text-[13px] font-medium text-foreground',
            (disabled || item.disabled) && 'cursor-not-allowed opacity-50'
          )}
        >
          {item.label}
        </label>
      </div>
    {/if}
  {/each}
</BitsRadioGroup.Root>
