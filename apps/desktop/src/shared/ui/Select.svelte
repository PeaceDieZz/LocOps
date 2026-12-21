<script lang="ts">
  import { Select as BitsSelect } from 'bits-ui';
  import type { SelectOption } from '../../types/tokens';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    value?: string;
    items: SelectOption[];
    placeholder?: string;
    disabled?: boolean;
    invalid?: boolean;
    id?: string;
    size?: 'sm' | 'md';
    ariaLabel?: string;
    testId?: string;
    class?: string;
    onchange?: (value: string) => void;
  }

  let {
    value = $bindable(''),
    items,
    placeholder = '',
    disabled = false,
    invalid = false,
    id,
    size = 'md',
    ariaLabel,
    testId,
    class: className = '',
    onchange,
  }: Props = $props();

  const selectedOption = $derived(items.find((item) => item.value === value) ?? null);
</script>

<BitsSelect.Root
  type="single"
  {items}
  bind:value={value as never}
  {disabled}
  onValueChange={(next) => {
    if (typeof next === 'string') {
      onchange?.(next);
    }
  }}
>
  <BitsSelect.Trigger
    {id}
    aria-label={ariaLabel}
    aria-invalid={invalid || undefined}
    data-testid={testId}
    class={cn(
      'group inline-flex w-full items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border bg-background px-3 text-[13px] font-medium text-foreground transition-colors duration-150',
      'hover:border-border-hover hover:bg-surface-hover/60',
      'focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/20',
      'data-[state=open]:border-accent data-[state=open]:ring-2 data-[state=open]:ring-accent/20',
      'aria-[invalid=true]:border-danger-fg aria-[invalid=true]:focus-visible:ring-danger-fg/20',
      'disabled:cursor-not-allowed disabled:opacity-50',
      size === 'sm'
        ? 'h-[var(--density-control-height-sm)] px-2.5 text-xs'
        : 'h-[var(--density-control-height)]',
      className
    )}
  >
    <span class={cn('truncate text-left', !selectedOption && 'text-muted-fg')}>
      {selectedOption ? selectedOption.label : placeholder}
    </span>
    <Icon
      name="chevron-down"
      size={14}
      class="shrink-0 text-muted-fg transition-transform duration-150 group-data-[state=open]:rotate-180"
    />
  </BitsSelect.Trigger>

  <BitsSelect.Portal>
    <BitsSelect.Content
      sideOffset={4}
      class="z-[1200] min-w-[var(--bits-select-anchor-width)] overflow-hidden rounded-[var(--radius-md)] border border-border bg-elevated p-1 text-foreground shadow-[var(--shadow-lg)] animate-locops-popover"
    >
      <BitsSelect.Viewport class="flex max-h-60 flex-col gap-0.5 overflow-y-auto">
        {#each items as item (item.value)}
          <BitsSelect.Item
            value={item.value}
            label={item.label}
            disabled={item.disabled}
            class={cn(
              'relative flex w-full cursor-pointer items-center justify-between gap-2 rounded-[var(--radius-xs)] px-2.5 py-1.5 text-[13px] text-foreground select-none outline-none transition-colors',
              'data-[selected]:bg-accent-subtle data-[selected]:font-medium data-[selected]:text-accent',
              'data-[highlighted]:bg-surface-active data-[highlighted]:text-foreground',
              'data-[disabled]:pointer-events-none data-[disabled]:opacity-45'
            )}
          >
            {#snippet children({ selected })}
              <div class="flex min-w-0 flex-1 flex-col">
                <span class="truncate">{item.label}</span>
                {#if item.description}
                  <span class="truncate text-[11px] text-muted-fg">{item.description}</span>
                {/if}
              </div>
              {#if selected}
                <Icon name="check" size={13} class="shrink-0 text-accent" />
              {/if}
            {/snippet}
          </BitsSelect.Item>
        {/each}
      </BitsSelect.Viewport>
    </BitsSelect.Content>
  </BitsSelect.Portal>
</BitsSelect.Root>
