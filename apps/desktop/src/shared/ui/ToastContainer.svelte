<script lang="ts">
  import { notificationService } from '../notifications/notificationService.svelte';
  import { t } from '../i18n/localizationService.svelte';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  const toasts = $derived(notificationService.toasts);
</script>

{#if toasts.length > 0}
  <aside
    class="pointer-events-none fixed right-5 bottom-5 z-[1300] flex w-[calc(100vw-2.5rem)] max-w-[380px] flex-col-reverse gap-2.5"
    aria-label={t('notifications.ariaRegionLabel')}
    role="region"
  >
    {#each toasts as toast (toast.id)}
      <div
        role="alert"
        aria-live="polite"
        data-testid="toast-item"
        onmouseenter={() => notificationService.pauseToast(toast.id)}
        onmouseleave={() => notificationService.resumeToast(toast.id)}
        onfocusin={() => notificationService.pauseToast(toast.id)}
        onfocusout={() => notificationService.resumeToast(toast.id)}
        class={cn(
          'pointer-events-auto relative flex flex-col overflow-hidden rounded-[var(--radius-md)] border border-border bg-surface shadow-[var(--shadow-lg)] animate-locops-popover'
        )}
      >
        <div class="flex items-start gap-3 px-3.5 py-3">
          <div
            class={cn(
              'flex size-7 shrink-0 items-center justify-center rounded-[var(--radius-sm)] border',
              toast.type === 'success' && 'border-success-border bg-success-bg text-success-fg',
              toast.type === 'warning' && 'border-warning-border bg-warning-bg text-warning-fg',
              toast.type === 'error' && 'border-danger-border bg-danger-bg text-danger-fg',
              toast.type === 'info' && 'border-info-border bg-info-bg text-accent'
            )}
            aria-hidden="true"
          >
            {#if toast.type === 'success'}
              <Icon name="check-circle" size={15} />
            {:else if toast.type === 'warning'}
              <Icon name="alert-triangle" size={15} />
            {:else if toast.type === 'error'}
              <Icon name="x-circle" size={15} />
            {:else}
              <Icon name="info" size={15} />
            {/if}
          </div>

          <div class="flex min-w-0 flex-1 flex-col gap-0.5 pt-0.5">
            <div class="text-[13px] font-semibold leading-snug text-foreground">{toast.title}</div>
            {#if toast.message}
              <div class="break-words text-xs leading-relaxed text-secondary-fg">
                {toast.message}
              </div>
            {/if}
          </div>

          <button
            type="button"
            class="inline-flex size-6 shrink-0 items-center justify-center rounded-[var(--radius-xs)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent"
            aria-label={t('common.close')}
            onclick={() => notificationService.dismissToast(toast.id)}
          >
            <Icon name="x" size={13} />
          </button>
        </div>

        {#if toast.durationMs > 0}
          <div class="h-[2px] w-full bg-border-subtle/70" aria-hidden="true">
            <div
              class={cn(
                'locops-toast-progress h-full w-full',
                toast.type === 'success' && 'bg-success-fg',
                toast.type === 'warning' && 'bg-warning-fg',
                toast.type === 'error' && 'bg-danger-fg',
                toast.type === 'info' && 'bg-accent'
              )}
              style:animation-duration={`${toast.durationMs}ms`}
              style:animation-play-state={toast.paused ? 'paused' : 'running'}
            ></div>
          </div>
        {/if}
      </div>
    {/each}
  </aside>
{/if}
