<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { Button, CodeEditor, CodeHighlight, Icon, Input, Modal, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import type {
    CaddyConfigInspection,
    CaddyConfigSourceFormat,
    ConfigConversionResult,
    SavedConfigEntry,
  } from '../../types/gateway';

  interface Props {
    open?: boolean;
    mode: 'current' | 'custom';
    onclose?: () => void;
    onsaved?: (entry: SavedConfigEntry) => Promise<void> | void;
  }

  let { open = $bindable(false), mode, onclose, onsaved }: Props = $props();

  let name = $state('');
  let description = $state('');
  let format = $state<CaddyConfigSourceFormat>('caddyfile');
  let rawContent = $state('');
  let showPreview = $state(false);
  let isConverting = $state(false);
  let isLoadingFromCaddy = $state(false);
  let isSaving = $state(false);
  let pendingLossyConversion = $state<ConfigConversionResult | null>(null);
  let offlineNotice = $state<string | null>(null);
  const hasRedactedPlaceholders = $derived(mode === 'custom' && rawContent.includes('[REDACTED]'));

  $effect(() => {
    if (open) {
      name = '';
      description = '';
      format = 'caddyfile';
      rawContent = '';
      showPreview = false;
      pendingLossyConversion = null;
      offlineNotice = null;
    }
  });

  async function switchFormat(targetFormat: CaddyConfigSourceFormat): Promise<void> {
    if (targetFormat === format || isConverting) return;

    if (mode === 'current' || !rawContent.trim()) {
      format = targetFormat;
      pendingLossyConversion = null;
      offlineNotice = null;
      return;
    }

    isConverting = true;
    pendingLossyConversion = null;
    try {
      const res = await invoke<ConfigConversionResult>('gateway_convert_config_format', {
        content: rawContent,
        fromFormat: format,
        toFormat: targetFormat,
      });

      if (res.has_lossy_blocks && format === 'json' && targetFormat === 'caddyfile') {
        pendingLossyConversion = res;
        return;
      }

      rawContent = res.converted_content;
      format = res.target_format;
      offlineNotice = res.used_offline_fallback ? t('gateway.saved.offlineFallbackNotice') : null;
    } catch (err: unknown) {
      notificationService.warning(t('gateway.saved.conversionFailed'), formatAppError(err));
    } finally {
      isConverting = false;
    }
  }

  function confirmLossyConversion(): void {
    if (!pendingLossyConversion) return;
    rawContent = pendingLossyConversion.converted_content;
    format = pendingLossyConversion.target_format;
    offlineNotice = pendingLossyConversion.used_offline_fallback
      ? t('gateway.saved.offlineFallbackNotice')
      : null;
    pendingLossyConversion = null;
  }

  function formatJsonContent(): void {
    if (format !== 'json' || !rawContent.trim()) return;
    try {
      rawContent = JSON.stringify(JSON.parse(rawContent), null, 2);
    } catch (err: unknown) {
      notificationService.warning(t('gateway.jsonSyntaxError'), formatAppError(err));
    }
  }

  async function loadFromActiveCaddy(): Promise<void> {
    if (isLoadingFromCaddy || isConverting) return;
    isLoadingFromCaddy = true;
    try {
      const targetFormat = format;
      const inspection = await invoke<CaddyConfigInspection>('gateway_caddy_inspect_config');
      if (inspection?.raw_content) {
        const sourceFormat: CaddyConfigSourceFormat =
          inspection.format === 'json' ? 'json' : 'caddyfile';
        let loadedContent = inspection.raw_content;
        let nextOfflineNotice: string | null = null;

        if (sourceFormat !== targetFormat) {
          const converted = await invoke<ConfigConversionResult>('gateway_convert_config_format', {
            content: loadedContent,
            fromFormat: sourceFormat,
            toFormat: targetFormat,
          });
          loadedContent = converted.converted_content;
          nextOfflineNotice = converted.used_offline_fallback
            ? t('gateway.saved.offlineFallbackNotice')
            : null;
        } else if (targetFormat === 'json') {
          try {
            loadedContent = JSON.stringify(JSON.parse(loadedContent), null, 2);
          } catch {
            // ignore
          }
        }

        rawContent = loadedContent;
        format = targetFormat;
        offlineNotice = nextOfflineNotice;
        pendingLossyConversion = null;
        notificationService.success(t('gateway.configLoadedTitle'), t('gateway.configLoadedDesc'));
      } else {
        notificationService.warning(t('gateway.configEmptyTitle'), '');
      }
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    } finally {
      isLoadingFromCaddy = false;
    }
  }

  async function handleSubmit(): Promise<void> {
    if (!name.trim() || isSaving) return;
    if (mode === 'custom' && !rawContent.trim()) return;

    isSaving = true;
    try {
      const saved = await invoke<SavedConfigEntry>('gateway_save_config', {
        name: name.trim(),
        description: description.trim() || null,
        sourceKind: mode,
        sourceFormat: format,
        rawContent: mode === 'custom' ? rawContent : null,
      });
      notificationService.success(t('gateway.saved.saveSuccess'), saved.name);
      open = false;
      await onsaved?.(saved);
    } catch (err: unknown) {
      notificationService.error(t('gateway.saved.saveFailed'), formatAppError(err));
    } finally {
      isSaving = false;
    }
  }
</script>

<Modal
  bind:open
  title={mode === 'current'
    ? t('gateway.saved.modalTitleCurrent')
    : t('gateway.saved.modalTitleCustom')}
  size={mode === 'custom' ? 'lg' : 'md'}
  testId="saved-config-modal"
  {onclose}
>
  <form
    class="flex flex-col gap-3.5"
    onsubmit={(e) => {
      e.preventDefault();
      void handleSubmit();
    }}
  >
    <Input
      id="saved-config-name"
      label={t('gateway.saved.nameLabel')}
      placeholder={t('gateway.saved.namePlaceholder')}
      bind:value={name}
    />

    <Input
      id="saved-config-desc"
      label={t('gateway.saved.descLabel')}
      placeholder={t('gateway.saved.descPlaceholder')}
      bind:value={description}
    />

    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-secondary-fg">{t('gateway.formatLabel')}:</span>
        <div
          class="inline-flex h-[var(--density-control-height-sm)] items-center gap-0.5 rounded-[var(--radius-sm)] border border-border bg-background p-0.5"
        >
          <button
            type="button"
            disabled={isConverting}
            onclick={() => void switchFormat('caddyfile')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              format === 'caddyfile'
                ? 'bg-accent text-accent-fg'
                : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddyfile
          </button>
          <button
            type="button"
            disabled={isConverting}
            onclick={() => void switchFormat('json')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              format === 'json' ? 'bg-accent text-accent-fg' : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddy JSON
          </button>
        </div>

        {#if isConverting}
          <span class="inline-flex items-center gap-1.5 text-xs text-muted-fg">
            <Icon name="refresh-cw" size={12} class="animate-spin" />
            <span>{t('gateway.saved.converting')}</span>
          </span>
        {/if}
      </div>

      {#if mode === 'custom'}
        <div class="flex items-center gap-1.5">
          <Button
            variant="outline"
            size="sm"
            loading={isLoadingFromCaddy}
            disabled={isConverting || isSaving}
            onclick={() => void loadFromActiveCaddy()}
          >
            <Icon name="refresh-cw" size={12} />
            <span>{t('common.loadFromCaddy')}</span>
          </Button>
          {#if format === 'json'}
            <Button
              variant="outline"
              size="sm"
              disabled={!rawContent.trim()}
              onclick={formatJsonContent}
            >
              {t('common.formatJson')}
            </Button>
          {/if}
          <Button
            variant="ghost"
            size="sm"
            disabled={!rawContent.trim()}
            onclick={() => {
              showPreview = !showPreview;
            }}
          >
            <Icon name={showPreview ? 'edit' : 'eye'} size={13} />
            <span>{t('gateway.history.viewSnapshot')}</span>
          </Button>
        </div>
      {/if}
    </div>

    {#if pendingLossyConversion}
      <div
        role="alert"
        class="flex flex-col gap-2 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs text-warning-fg"
      >
        <div class="flex items-center gap-2 font-semibold">
          <Icon name="alert-triangle" size={14} class="shrink-0" />
          <span>{t('gateway.saved.lossyWarningTitle')}</span>
        </div>
        <ul class="m-0 list-disc space-y-0.5 pl-4 text-[11px]">
          {#each pendingLossyConversion.warnings as warn, idx (`lossy-${idx}`)}
            <li>{warn}</li>
          {/each}
        </ul>
        <div class="flex flex-wrap items-center gap-2 pt-1">
          <Button variant="soft" size="sm" onclick={confirmLossyConversion}>
            {t('gateway.saved.lossyWarningConfirm')}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onclick={() => {
              pendingLossyConversion = null;
            }}
          >
            {t('gateway.saved.lossyWarningCancel')}
          </Button>
        </div>
      </div>
    {/if}

    {#if offlineNotice}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg/70 px-3 py-2 text-[11px] text-info-fg"
      >
        <Icon name="alert-circle" size={13} class="shrink-0" />
        <span>{offlineNotice}</span>
      </div>
    {/if}

    {#if hasRedactedPlaceholders}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg/70 px-3 py-2 text-[11px] text-info-fg"
      >
        <Icon name="shield" size={13} class="shrink-0" />
        <span>{t('gateway.redactedSecretsPreserveHint')}</span>
      </div>
    {/if}

    {#if mode === 'custom'}
      {#if showPreview}
        <div
          class="max-h-72 overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3"
        >
          <CodeHighlight
            code={rawContent || '# Empty'}
            language={format === 'json' ? 'json' : 'caddyfile'}
          />
        </div>
      {:else}
        <CodeEditor
          rows={9}
          label={t('gateway.saved.contentLabel')}
          language={format === 'json' ? 'json' : 'caddyfile'}
          bind:value={rawContent}
          placeholder={format === 'caddyfile'
            ? 'mysite.localhost {\n    reverse_proxy 127.0.0.1:3000\n    tls internal\n}'
            : '{\n  "apps": {\n    "http": { "servers": { "locops": { ... } } }\n  }\n}'}
        />
      {/if}
    {/if}
  </form>

  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isSaving}
      onclick={() => {
        open = false;
        onclose?.();
      }}
    >
      {t('gateway.cancelButton')}
    </Button>
    <Button
      variant="primary"
      size="sm"
      loading={isSaving}
      disabled={!name.trim() || (mode === 'custom' && !rawContent.trim()) || isSaving}
      onclick={() => void handleSubmit()}
    >
      <Icon name="check" size={14} />
      <span>{t('gateway.saved.saveAction')}</span>
    </Button>
  {/snippet}
</Modal>
