<script lang="ts">
  import { untrack } from 'svelte';
  import { t, formatAppError, formatApplyOutcome } from '../i18n/localizationService.svelte';
  import { Badge, Button, CodeEditor, Icon, Modal, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { gatewayConfigService } from './gatewayConfigService.svelte';
  import { formatPreservedDirectives } from './snapshotDisplay';
  import type {
    CaddyConfigImportPreview,
    CaddyConfigSourceFormat,
    ConfigConversionResult,
  } from '../../types/gateway';

  interface Props {
    open?: boolean;
    onImportApplied: () => Promise<void>;
  }

  let { open = $bindable(false), onImportApplied }: Props = $props();

  let importContent = $state('');
  let importFormat = $state<CaddyConfigSourceFormat>('caddyfile');
  let importPreview = $state<CaddyConfigImportPreview | null>(null);
  let isConvertingImport = $state(false);
  let pendingImportLossy = $state<ConfigConversionResult | null>(null);
  let importOfflineNotice = $state<string | null>(null);
  let isPreviewing = $state(false);
  let isApplying = $state(false);

  const readableImportDirectives = $derived(
    formatPreservedDirectives(importPreview?.preserved_directives ?? [])
  );
  const hasRedactedPlaceholders = $derived(importContent.includes('[REDACTED]'));

  $effect(() => {
    if (!open) return;
    untrack(() => {
      importContent = '';
      importPreview = null;
      pendingImportLossy = null;
      importOfflineNotice = null;
      isConvertingImport = false;
    });
  });

  async function switchImportFormat(targetFormat: CaddyConfigSourceFormat): Promise<void> {
    if (targetFormat === importFormat || isConvertingImport) return;
    pendingImportLossy = null;

    if (!importContent.trim()) {
      importFormat = targetFormat;
      importOfflineNotice = null;
      importPreview = null;
      return;
    }

    isConvertingImport = true;
    try {
      const res = await gatewayConfigService.convertConfigFormat(
        importContent,
        importFormat,
        targetFormat
      );

      if (res.has_lossy_blocks && importFormat === 'json' && targetFormat === 'caddyfile') {
        pendingImportLossy = res;
        return;
      }

      importContent = res.converted_content;
      importFormat = res.target_format;
      importPreview = null;
      importOfflineNotice = res.used_offline_fallback
        ? t('gateway.saved.offlineFallbackNotice')
        : null;
    } catch (err: unknown) {
      notificationService.warning(t('gateway.saved.conversionFailed'), formatAppError(err));
    } finally {
      isConvertingImport = false;
    }
  }

  function confirmImportLossyConversion(): void {
    if (!pendingImportLossy) return;
    importContent = pendingImportLossy.converted_content;
    importFormat = pendingImportLossy.target_format;
    importPreview = null;
    importOfflineNotice = pendingImportLossy.used_offline_fallback
      ? t('gateway.saved.offlineFallbackNotice')
      : null;
    pendingImportLossy = null;
  }

  function formatJsonInput(): void {
    if (!importContent.trim()) return;
    try {
      const parsed = JSON.parse(importContent);
      importContent = JSON.stringify(parsed, null, 2);
    } catch (err: unknown) {
      notificationService.warning(t('gateway.jsonSyntaxError'), formatAppError(err));
    }
  }

  async function loadFromActiveCaddy(): Promise<void> {
    try {
      const targetFormat = importFormat;
      const inspection = await gatewayConfigService.inspectConfig();
      if (inspection?.raw_content) {
        const sourceFormat: CaddyConfigSourceFormat =
          inspection.format === 'json' ? 'json' : 'caddyfile';
        let loadedContent = inspection.raw_content;
        let nextOfflineNotice: string | null = null;

        if (sourceFormat !== targetFormat) {
          const converted = await gatewayConfigService.convertConfigFormat(
            loadedContent,
            sourceFormat,
            targetFormat
          );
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

        importContent = loadedContent;
        importFormat = targetFormat;
        importOfflineNotice = nextOfflineNotice;
        pendingImportLossy = null;
        await previewImport();
        notificationService.success(t('gateway.configLoadedTitle'), t('gateway.configLoadedDesc'));
      } else {
        notificationService.warning(t('gateway.configEmptyTitle'), '');
      }
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    }
  }

  async function previewImport(): Promise<void> {
    if (!importContent.trim()) return;
    isPreviewing = true;
    try {
      importPreview = await gatewayConfigService.previewImport(importContent, importFormat);
      if (!importPreview.validation.is_valid) {
        notificationService.warning(
          t('gateway.configValidationFailed'),
          importPreview.validation.diagnostics.join('; ')
        );
      }
    } catch (err: unknown) {
      notificationService.error(t('gateway.configValidationFailed'), formatAppError(err));
    } finally {
      isPreviewing = false;
    }
  }

  async function applyImport(): Promise<void> {
    if (!importPreview) return;
    isApplying = true;
    try {
      const outcome = await gatewayConfigService.applyImport(importPreview);
      if (outcome.applied) {
        notificationService.success(t('gateway.configAppliedSuccess'), formatApplyOutcome(outcome));
        open = false;
        await onImportApplied();
      } else {
        notificationService.error(t('gateway.configValidationFailed'), formatApplyOutcome(outcome));
      }
    } catch (err: unknown) {
      const formatted = formatAppError(err);
      notificationService.error(t('gateway.configValidationFailed'), formatted);
    } finally {
      isApplying = false;
    }
  }
</script>

<!-- Import External Config Modal -->
<Modal
  bind:open
  title={t('gateway.importModalTitle')}
  description={t('gateway.importModalDesc')}
  size="lg"
>
  <div class="flex flex-col gap-3.5">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-secondary-fg">{t('gateway.formatLabel')}:</span>
        <div
          class="inline-flex h-[var(--density-control-height-sm)] items-center gap-0.5 rounded-[var(--radius-sm)] border border-border bg-background p-0.5"
        >
          <button
            type="button"
            disabled={isConvertingImport || isPreviewing}
            onclick={() => void switchImportFormat('caddyfile')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              importFormat === 'caddyfile'
                ? 'bg-accent text-accent-fg'
                : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddyfile
          </button>
          <button
            type="button"
            disabled={isConvertingImport || isPreviewing}
            onclick={() => void switchImportFormat('json')}
            class={cn(
              'h-full rounded-[4px] px-2.5 text-xs font-medium transition-colors',
              importFormat === 'json'
                ? 'bg-accent text-accent-fg'
                : 'text-muted-fg hover:text-foreground'
            )}
          >
            Caddy JSON
          </button>
        </div>

        {#if isConvertingImport}
          <span class="inline-flex items-center gap-1.5 text-xs text-muted-fg">
            <Icon name="refresh-cw" size={12} class="animate-spin" />
            <span>{t('gateway.saved.converting')}</span>
          </span>
        {/if}

        {#if importFormat === 'json'}
          <Button
            variant="outline"
            size="sm"
            onclick={formatJsonInput}
            disabled={!importContent.trim()}
          >
            {t('common.formatJson')}
          </Button>
        {/if}
      </div>

      <Button variant="secondary" size="sm" onclick={loadFromActiveCaddy} disabled={isPreviewing}>
        {t('common.loadFromCaddy')}
      </Button>
    </div>

    {#if pendingImportLossy}
      <div
        role="alert"
        class="flex flex-col gap-2 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs text-warning-fg"
      >
        <div class="flex items-center gap-2 font-semibold">
          <Icon name="alert-triangle" size={14} class="shrink-0" />
          <span>{t('gateway.saved.lossyWarningTitle')}</span>
        </div>
        <ul class="m-0 list-disc space-y-0.5 pl-4 text-[11px]">
          {#each pendingImportLossy.warnings as warn, idx (`import-lossy-${idx}`)}
            <li>{warn}</li>
          {/each}
        </ul>
        <div class="flex flex-wrap items-center gap-2 pt-1">
          <Button variant="soft" size="sm" onclick={confirmImportLossyConversion}>
            {t('gateway.saved.lossyWarningConfirm')}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onclick={() => {
              pendingImportLossy = null;
            }}
          >
            {t('gateway.saved.lossyWarningCancel')}
          </Button>
        </div>
      </div>
    {/if}

    {#if importOfflineNotice}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg/70 px-3 py-2 text-[11px] text-info-fg"
      >
        <Icon name="alert-circle" size={13} class="shrink-0" />
        <span>{importOfflineNotice}</span>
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

    <CodeEditor
      rows={9}
      language={importFormat === 'json' ? 'json' : 'caddyfile'}
      bind:value={importContent}
      placeholder={importFormat === 'caddyfile'
        ? 'mysite.local {\n    reverse_proxy 127.0.0.1:3000\n    encode gzip\n}'
        : '{\n  "apps": {\n    "http": { ... }\n  }\n}'}
    />

    <div class="flex items-center justify-start">
      <Button
        variant="secondary"
        size="sm"
        onclick={previewImport}
        loading={isPreviewing}
        disabled={!importContent.trim()}
      >
        <Icon name="alert-circle" size={14} />
        <span>{t('gateway.previewButton')}</span>
      </Button>
    </div>

    {#if importPreview}
      <div
        class={cn(
          'flex flex-col gap-2.5 rounded-[var(--radius-md)] border p-3.5',
          importPreview.validation.is_valid
            ? 'border-border bg-surface'
            : 'border-danger-border bg-danger-bg/40'
        )}
      >
        <div class="flex flex-wrap items-center gap-2">
          <Badge variant={importPreview.validation.is_valid ? 'success' : 'danger'} size="sm">
            {importPreview.validation.is_valid
              ? t('gateway.validationPassed')
              : t('gateway.validationFailed')}
          </Badge>
          <span class="text-xs text-secondary-fg">
            {t('gateway.routesDiscovered', { count: importPreview.imported_routes.length })}
          </span>
          <span class="text-xs text-secondary-fg">
            {t('gateway.directivesPreserved', {
              count: readableImportDirectives.length,
            })}
          </span>
        </div>

        {#if !importPreview.validation.is_valid}
          <div class="flex flex-col gap-1">
            {#each importPreview.validation.diagnostics as err, errIdx (err + '-' + errIdx)}
              <div class="flex items-center gap-1.5 text-xs text-danger-fg">
                <Icon name="alert-triangle" size={13} />
                <span>{err}</span>
              </div>
            {/each}
          </div>
        {/if}

        {#if importPreview.imported_routes.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-xs font-semibold text-muted-fg">{t('gateway.routesToImport')}</span>
            <div class="flex flex-wrap gap-1.5">
              {#each importPreview.imported_routes as r (r.id || r.domain)}
                <div
                  class="inline-flex items-center gap-1.5 rounded-[var(--radius-xs)] border border-border bg-background px-2 py-1 font-mono text-xs"
                >
                  <span class="font-medium text-foreground">{r.domain}</span>
                  <span class="text-muted-fg">→</span>
                  <span class="text-secondary-fg">{r.target.host}:{r.target.port}</span>
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if readableImportDirectives.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-xs font-semibold text-muted-fg">
              {t('gateway.preservedDirectivesHeader')}
            </span>
            <div class="flex flex-wrap gap-1.5">
              {#each readableImportDirectives as item, dIdx (item.directive + '-' + dIdx)}
                <span
                  class="inline-flex items-center gap-1.5 rounded-[var(--radius-xs)] border border-border bg-background px-2 py-0.5 text-[11px]"
                >
                  {#if item.scope}
                    <Badge variant="neutral" size="sm">
                      {item.scope === 'global' ? t('gateway.directiveScopeGlobal') : item.scope}
                    </Badge>
                  {/if}
                  <code class="font-mono text-foreground">{item.directive}</code>
                </span>
              {/each}
            </div>
          </div>
        {/if}
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <Button
      variant="ghost"
      size="sm"
      onclick={() => {
        open = false;
      }}
    >
      {t('gateway.cancelButton')}
    </Button>
    <Button
      variant="primary"
      size="sm"
      loading={isApplying}
      onclick={applyImport}
      disabled={!importPreview || !importPreview.validation.is_valid || isApplying}
    >
      {#if !isApplying}
        <Icon name="check" size={14} />
      {/if}
      <span>{isApplying ? t('gateway.operating') : t('gateway.applyButton')}</span>
    </Button>
  {/snippet}
</Modal>
