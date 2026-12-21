<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Dialog as BitsDialog } from 'bits-ui';
  import { tv } from 'tailwind-variants';
  import { t } from '../i18n/localizationService.svelte';
  import Icon from './Icon.svelte';
  import { cn } from './utils';

  const dialogContentVariants = tv({
    base: [
      'fixed left-1/2 top-1/2 z-[1010] -translate-x-1/2 -translate-y-1/2',
      'flex flex-col w-[calc(100vw-2rem)] max-h-[88vh]',
      'rounded-[var(--radius-lg)] border border-border bg-surface text-foreground shadow-[var(--shadow-lg)]',
      'overflow-hidden focus:outline-none animate-locops-dialog',
    ],
    variants: {
      size: {
        sm: 'max-w-[420px]',
        md: 'max-w-[560px]',
        lg: 'max-w-[720px]',
        xl: 'max-w-[900px]',
      },
    },
    defaultVariants: {
      size: 'md',
    },
  });

  interface Props {
    open?: boolean;
    title?: string;
    description?: string;
    size?: 'sm' | 'md' | 'lg' | 'xl';
    testId?: string;
    class?: string;
    onclose?: () => void;
    header?: Snippet;
    children?: Snippet;
    footer?: Snippet;
  }

  let {
    open = $bindable(false),
    title,
    description,
    size = 'md',
    testId,
    class: className = '',
    onclose,
    header,
    children,
    footer,
  }: Props = $props();

  function handleClose(): void {
    open = false;
    onclose?.();
  }
</script>

<BitsDialog.Root
  bind:open
  onOpenChange={(next) => {
    if (!next) {
      onclose?.();
    }
  }}
>
  <BitsDialog.Portal>
    <BitsDialog.Overlay
      class="fixed inset-0 z-[1000] bg-black/55 backdrop-blur-[2px]"
      data-testid={testId ? `${testId}-backdrop` : undefined}
    />
    <BitsDialog.Content class={cn(dialogContentVariants({ size }), className)} data-testid={testId}>
      <div
        class="flex shrink-0 items-start justify-between gap-4 border-b border-border bg-surface px-5 py-4"
      >
        {#if header}
          {@render header()}
        {:else}
          <div class="flex min-w-0 flex-1 flex-col gap-1">
            {#if title}
              <BitsDialog.Title class="m-0 text-base font-semibold leading-snug text-foreground">
                {title}
              </BitsDialog.Title>
            {/if}
            {#if description}
              <BitsDialog.Description class="m-0 text-[13px] leading-normal text-secondary-fg">
                {description}
              </BitsDialog.Description>
            {/if}
          </div>
          <BitsDialog.Close
            type="button"
            class="inline-flex size-7 shrink-0 items-center justify-center rounded-[var(--radius-sm)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-label={t('common.close')}
            onclick={handleClose}
            data-testid="modal-close-btn"
          >
            <Icon name="x" size={14} />
          </BitsDialog.Close>
        {/if}
      </div>

      {#if children}
        <div class="flex-1 overflow-y-auto px-5 py-4 text-sm text-secondary-fg">
          {@render children()}
        </div>
      {/if}

      {#if footer}
        <div
          class="flex shrink-0 items-center justify-end gap-2.5 border-t border-border bg-background/60 px-5 py-3.5"
        >
          {@render footer()}
        </div>
      {/if}
    </BitsDialog.Content>
  </BitsDialog.Portal>
</BitsDialog.Root>
