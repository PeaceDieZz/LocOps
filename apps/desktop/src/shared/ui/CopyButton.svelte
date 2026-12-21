<script lang="ts">
  import { notificationService } from '../notifications/notificationService.svelte';
  import { t } from '../i18n/localizationService.svelte';
  import Icon from './Icon.svelte';
  import Tooltip from './Tooltip.svelte';
  import { cn } from './utils';

  interface Props {
    text: string;
    title?: string;
    toastNotice?: string;
    class?: string;
    size?: 'sm' | 'md';
  }

  let {
    text,
    title = t('common.copy'),
    toastNotice,
    class: className = '',
    size = 'sm',
  }: Props = $props();

  let copied = $state(false);
  let resetTimer: ReturnType<typeof setTimeout> | null = null;

  $effect(() => {
    return () => {
      if (resetTimer) {
        clearTimeout(resetTimer);
        resetTimer = null;
      }
    };
  });

  async function handleCopy(e: MouseEvent): Promise<void> {
    e.stopPropagation();
    e.preventDefault();

    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard) {
        await navigator.clipboard.writeText(text);
      } else {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
      }

      copied = true;
      if (toastNotice) {
        notificationService.success(toastNotice);
      }

      if (resetTimer) clearTimeout(resetTimer);
      resetTimer = setTimeout(() => {
        copied = false;
      }, 1500);
    } catch (err) {
      console.warn('Failed to copy to clipboard:', err);
    }
  }
</script>

<Tooltip text={title}>
  <button
    type="button"
    onclick={handleCopy}
    aria-label={title}
    class={cn(
      'inline-flex shrink-0 items-center justify-center rounded-[var(--radius-xs)] border transition-all duration-150',
      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
      copied
        ? 'border-success-border bg-success-bg text-success-fg'
        : 'border-transparent bg-transparent text-muted-fg hover:border-border-subtle hover:bg-surface-hover hover:text-foreground',
      size === 'md' ? 'size-7' : 'size-6',
      className
    )}
  >
    {#if copied}
      <Icon name="check" size={size === 'md' ? 13 : 12} />
    {:else}
      <Icon name="copy" size={size === 'md' ? 13 : 12} strokeWidth={1.75} />
    {/if}
  </button>
</Tooltip>
