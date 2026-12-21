<script lang="ts">
  import { Switch as BitsSwitch, useId } from 'bits-ui';
  import type { SwitchSize } from '../../types/tokens';
  import { cn } from './utils';

  type SwitchTone = 'accent' | 'status';

  interface Props {
    checked?: boolean;
    disabled?: boolean;
    size?: SwitchSize;
    tone?: SwitchTone;
    label?: string;
    description?: string;
    ariaLabel?: string;
    testId?: string;
    class?: string;
    onchange?: (checked: boolean) => void;
  }

  let {
    checked = $bindable(false),
    disabled = false,
    size = 'md',
    tone = 'accent',
    label,
    description,
    ariaLabel,
    testId,
    class: className = '',
    onchange,
  }: Props = $props();

  const controlId = useId();
</script>

<div class={cn('inline-flex items-center gap-2.5', disabled && 'opacity-50', className)}>
  <BitsSwitch.Root
    id={controlId}
    bind:checked
    {disabled}
    aria-label={ariaLabel || label || 'Toggle'}
    data-testid={testId}
    onCheckedChange={(next) => onchange?.(next)}
    class={cn(
      'peer relative inline-flex shrink-0 cursor-pointer items-center rounded-full border p-0.5 transition-colors duration-150',
      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background',
      'disabled:cursor-not-allowed',
      tone === 'status'
        ? [
            'data-[state=checked]:border-success-border data-[state=checked]:bg-success-fg',
            'data-[state=unchecked]:border-danger-border data-[state=unchecked]:bg-danger-fg/80 hover:data-[state=unchecked]:bg-danger-fg/95',
          ]
        : [
            'data-[state=checked]:border-accent data-[state=checked]:bg-accent',
            'data-[state=unchecked]:border-border data-[state=unchecked]:bg-surface-active hover:data-[state=unchecked]:border-border-hover',
          ],
      size === 'sm' ? 'h-[18px] w-[32px]' : 'h-[22px] w-[38px]'
    )}
  >
    <BitsSwitch.Thumb
      class={cn(
        'pointer-events-none block rounded-full shadow-xs transition-transform duration-150',
        tone === 'status'
          ? 'bg-white'
          : 'data-[state=checked]:bg-accent-fg data-[state=unchecked]:bg-secondary-fg',
        size === 'sm'
          ? 'size-3 data-[state=checked]:translate-x-3.5 data-[state=unchecked]:translate-x-0'
          : 'size-4 data-[state=checked]:translate-x-4 data-[state=unchecked]:translate-x-0'
      )}
    />
  </BitsSwitch.Root>

  {#if label || description}
    <label for={controlId} class="flex cursor-pointer flex-col gap-0.5 select-none">
      {#if label}
        <span class="text-[13px] font-medium leading-tight text-foreground">{label}</span>
      {/if}
      {#if description}
        <span class="text-xs leading-snug text-muted-fg">{description}</span>
      {/if}
    </label>
  {/if}
</div>
