<script lang="ts">
  import type { Snippet } from 'svelte';
  import { DropdownMenu as BitsDropdownMenu } from 'bits-ui';
  import type { DropdownMenuItem } from '../../types/tokens';
  import Icon from './Icon.svelte';
  import { t } from '../i18n/localizationService.svelte';
  import { cn } from './utils';

  interface Props {
    items: DropdownMenuItem[];
    align?: 'left' | 'right';
    ariaLabel?: string;
    testId?: string;
    onselect?: (item: DropdownMenuItem) => void;
    trigger?: Snippet;
  }

  let {
    items,
    align = 'right',
    ariaLabel = t('common.actionsMenu'),
    testId,
    onselect,
    trigger,
  }: Props = $props();

  let open = $state(false);
</script>

<BitsDropdownMenu.Root bind:open>
  {#if trigger}
    <BitsDropdownMenu.Trigger>
      {#snippet child({ props })}
        <span {...props} class="inline-flex items-center" data-testid={testId}>
          {@render trigger()}
        </span>
      {/snippet}
    </BitsDropdownMenu.Trigger>
  {:else}
    <BitsDropdownMenu.Trigger
      type="button"
      aria-label={ariaLabel}
      data-testid={testId}
      class="inline-flex size-7 items-center justify-center rounded-[var(--radius-sm)] border border-transparent text-muted-fg transition-colors hover:border-border-subtle hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring data-[state=open]:bg-surface-hover data-[state=open]:text-foreground"
    >
      <Icon name="more-vertical" size={14} />
    </BitsDropdownMenu.Trigger>
  {/if}

  <BitsDropdownMenu.Portal>
    <BitsDropdownMenu.Content
      align={align === 'right' ? 'end' : 'start'}
      sideOffset={5}
      class="z-[1200] min-w-[180px] rounded-[var(--radius-md)] border border-border bg-elevated p-1 text-foreground shadow-[var(--shadow-lg)] animate-locops-popover focus:outline-none"
    >
      {#each items as item (item.id)}
        <BitsDropdownMenu.Item
          disabled={item.disabled}
          onSelect={() => {
            if (!item.disabled) {
              onselect?.(item);
            }
          }}
          class={cn(
            'flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[var(--radius-xs)] px-2.5 py-1.5 text-left text-[13px] outline-none transition-colors select-none',
            item.danger
              ? 'text-danger-fg data-[highlighted]:bg-danger-bg data-[highlighted]:text-danger-fg'
              : 'text-foreground data-[highlighted]:bg-surface-active data-[highlighted]:text-foreground',
            item.disabled && 'pointer-events-none opacity-45'
          )}
        >
          <span class="flex min-w-0 items-center gap-2">
            {#if item.icon}
              <Icon name={item.icon} size={13} class="shrink-0" />
            {/if}
            <span class="truncate">{item.label}</span>
          </span>
          {#if item.shortcut}
            <kbd class="font-mono text-[10px] text-muted-fg">{item.shortcut}</kbd>
          {/if}
        </BitsDropdownMenu.Item>
      {/each}
    </BitsDropdownMenu.Content>
  </BitsDropdownMenu.Portal>
</BitsDropdownMenu.Root>
