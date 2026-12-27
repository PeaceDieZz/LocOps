<script lang="ts">
  import type { Snippet } from 'svelte';
  import { t } from '../i18n/localizationService.svelte';
  import Button from './Button.svelte';
  import Modal from './Modal.svelte';

  interface Props {
    open?: boolean;
    title: string;
    description?: string;
    confirmLabel?: string;
    cancelLabel?: string;
    confirmVariant?: 'primary' | 'danger';
    loading?: boolean;
    size?: 'sm' | 'md';
    testId?: string;
    onconfirm: () => void | Promise<void>;
    oncancel: () => void;
    children?: Snippet;
  }

  let {
    open = $bindable(true),
    title,
    description,
    confirmLabel = t('common.delete'),
    cancelLabel = t('common.cancel'),
    confirmVariant = 'danger',
    loading = false,
    size = 'sm',
    testId,
    onconfirm,
    oncancel,
    children,
  }: Props = $props();
</script>

<Modal {open} {title} onclose={oncancel} {size} {testId}>
  {#if description}
    <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">{description}</p>
  {/if}
  {#if children}
    {@render children()}
  {/if}
  {#snippet footer()}
    <Button variant="secondary" onclick={oncancel} disabled={loading}>
      {cancelLabel}
    </Button>
    <Button variant={confirmVariant} onclick={onconfirm} {loading}>
      {confirmLabel}
    </Button>
  {/snippet}
</Modal>
