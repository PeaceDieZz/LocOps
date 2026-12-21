<script lang="ts">
  import { t, formatAppError, formatApplyOutcome } from '../i18n/localizationService.svelte';
  import { Badge, Button, CodeHighlight, CopyButton, Icon, Modal } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { routeService } from './routeService.svelte';
  import type { RoutePreviewResult } from '../../types/route';

  interface Props {
    open?: boolean;
    onapplied?: () => void;
    onclose?: () => void;
  }

  let { open = $bindable(false), onapplied, onclose }: Props = $props();

  let preview = $state<RoutePreviewResult | null>(null);
  let isLoading = $state(false);
  let isApplying = $state(false);
  let errorMessage = $state<string | null>(null);

  $effect(() => {
    if (open) {
      loadPreview();
    }
  });

  async function loadPreview(): Promise<void> {
    isLoading = true;
    errorMessage = null;
    try {
      preview = await routeService.previewCaddyfile();
    } catch (e: unknown) {
      errorMessage = formatAppError(e);
    } finally {
      isLoading = false;
    }
  }

  async function handleApply(): Promise<void> {
    isApplying = true;
    try {
      const outcome = await routeService.applyToGateway();
      if (outcome.applied) {
        notificationService.success(t('routes.appliedSuccess'), formatApplyOutcome(outcome));
        open = false;
        onapplied?.();
      } else {
        notificationService.error(t('routes.applyFailed'), formatApplyOutcome(outcome));
      }
    } catch (e: unknown) {
      notificationService.error(t('routes.applyFailed'), formatAppError(e));
    } finally {
      isApplying = false;
    }
  }

  function handleClose(): void {
    open = false;
    onclose?.();
  }
</script>

<Modal
  bind:open
  title={t('routes.previewModalTitle')}
  description={t('routes.previewModalDesc')}
  size="lg"
>
  <div class="flex flex-col gap-3.5">
    {#if isLoading}
      <div class="flex items-center justify-center gap-2.5 py-8 text-[13px] text-muted-fg">
        <span
          class="inline-block size-4 animate-spin rounded-full border-2 border-accent border-r-transparent"
          aria-hidden="true"
        ></span>
        <span>{t('routes.previewForming')}</span>
      </div>
    {:else if errorMessage}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={14} />
        <span>{errorMessage}</span>
      </div>
    {:else if preview}
      <div
        class="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3.5 py-2.5"
      >
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-xs font-medium text-muted-fg">{t('routes.previewActiveCount')}</span>
          <Badge variant="info" size="sm">{preview.active_routes_count}</Badge>
          {#if preview.is_valid}
            <Badge variant="success" size="sm">{t('routes.previewValid')}</Badge>
          {:else}
            <Badge variant="danger" size="sm">{t('routes.previewInvalid')}</Badge>
          {/if}
        </div>
        <CopyButton text={preview.caddyfile_preview} title={t('gateway.copyConfig')} />
      </div>

      {#if preview.diagnostics.length > 0}
        <div
          class="flex flex-col gap-1.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs text-warning-fg"
        >
          {#each preview.diagnostics as diag, diagIdx (diag + '-' + diagIdx)}
            <div class="flex items-center gap-2">
              <Icon name="alert-triangle" size={14} class="shrink-0" />
              <span>{diag}</span>
            </div>
          {/each}
        </div>
      {/if}

      <div
        class="max-h-[420px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-4"
      >
        <CodeHighlight code={preview.caddyfile_preview} language="caddyfile" />
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <Button variant="secondary" size="md" onclick={handleClose}>
      {t('common.close')}
    </Button>
    <Button
      variant="primary"
      size="md"
      loading={isApplying}
      onclick={handleApply}
      disabled={isApplying || !preview?.is_valid}
    >
      {t('routes.applyToGatewayBtn')}
    </Button>
  {/snippet}
</Modal>
