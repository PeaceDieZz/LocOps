<script lang="ts">
  import { Checkbox as BitsCheckbox, useId } from 'bits-ui';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    checked?: boolean;
    disabled?: boolean;
    label?: string;
    description?: string;
    id?: string;
    testId?: string;
    class?: string;
    onchange?: (checked: boolean) => void;
  }

  let {
    checked = $bindable(false),
    disabled = false,
    label,
    description,
    id,
    testId,
    class: className = '',
    onchange,
  }: Props = $props();

  const generatedId = useId();
  const controlId = $derived(id ?? generatedId);
</script>

<div class={cn('inline-flex items-start gap-2.5', disabled && 'opacity-50', className)}>
  <BitsCheckbox.Root
    id={controlId}
    bind:checked
    {disabled}
    onCheckedChange={(next) => onchange?.(next)}
    data-testid={testId}
    class={cn(
      'mt-0.5 inline-flex size-4 shrink-0 items-center justify-center rounded-[4px] border transition-colors duration-150',
      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
      'data-[state=checked]:border-accent data-[state=checked]:bg-accent data-[state=checked]:text-accent-fg',
      'data-[state=unchecked]:border-border data-[state=unchecked]:bg-background data-[state=unchecked]:hover:border-border-hover'
    )}
  >
    {#snippet children({ checked: isChecked })}
      {#if isChecked}
        <Icon name="check" size={11} strokeWidth={2.75} />
      {/if}
    {/snippet}
  </BitsCheckbox.Root>

  {#if label || description}
    <label for={controlId} class="flex cursor-pointer flex-col gap-0.5 select-none">
      {#if label}
        <span class="text-[13px] font-medium leading-snug text-foreground">{label}</span>
      {/if}
      {#if description}
        <span class="text-xs leading-normal text-muted-fg">{description}</span>
      {/if}
    </label>
  {/if}
</div>
