<script lang="ts">
  import type { IconName, StatusType } from '../../types/tokens';
  import Badge from './Badge.svelte';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  interface Props {
    status: StatusType;
    label?: string;
    showIcon?: boolean;
    size?: 'sm' | 'md';
    testId?: string;
    class?: string;
  }

  let {
    status,
    label,
    showIcon = true,
    size = 'sm',
    testId,
    class: className = '',
  }: Props = $props();

  const statusConfig = $derived.by(() => {
    switch (status) {
      case 'active':
        return {
          variant: 'success' as const,
          text: label || 'Active',
          icon: 'circle-dot' as IconName,
        };
      case 'inactive':
        return {
          variant: 'neutral' as const,
          text: label || 'Inactive',
          icon: 'circle' as IconName,
        };
      case 'warning':
        return {
          variant: 'warning' as const,
          text: label || 'Warning',
          icon: 'alert-triangle' as IconName,
        };
      case 'blocked':
      case 'error':
        return {
          variant: 'danger' as const,
          text: label || (status === 'blocked' ? 'Blocked' : 'Error'),
          icon: (status === 'blocked' ? 'ban' : 'x-circle') as IconName,
        };
      case 'pending':
        return {
          variant: 'info' as const,
          text: label || 'Pending',
          icon: 'clock' as IconName,
        };
      default:
        return {
          variant: 'neutral' as const,
          text: label || 'Unknown',
          icon: 'help-circle' as IconName,
        };
    }
  });
</script>

<Badge variant={statusConfig.variant} {size} pill {testId} class={cn(className)}>
  {#if showIcon}
    <Icon name={statusConfig.icon} size={size === 'sm' ? 11 : 12} />
  {/if}
  <span>{statusConfig.text}</span>
</Badge>
