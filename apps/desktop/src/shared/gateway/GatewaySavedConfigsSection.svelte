<script lang="ts">
  import { localizationStore, t, formatAppError } from '../i18n/localizationService.svelte';
  import { Badge, Button, CodeHighlight, Icon, Modal, Tooltip, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { gatewayConfigService } from './gatewayConfigService.svelte';
  import SavedConfigModal from './SavedConfigModal.svelte';
  import { formatGatewayLocalTime, formatRollbackOutcomeMessage } from './snapshotDisplay';
  import type { SavedConfigEntry, SavedConfigSummary } from '../../types/gateway';

  interface Props {
    savedConfigs: SavedConfigSummary[];
    isLoadingSaved: boolean;
    isRollingBack: boolean;
    isApplyingSaved?: boolean;
    onReloadSavedConfigs: () => Promise<void> | void;
    onSavedApplied: (previousSnapshotId: string | null) => Promise<void>;
  }

  let {
    savedConfigs,
    isLoadingSaved,
    isRollingBack,
    isApplyingSaved = $bindable(false),
    onReloadSavedConfigs,
    onSavedApplied,
  }: Props = $props();

  let showSaveConfigModal = $state(false);
  let saveConfigMode = $state<'current' | 'custom'>('current');
  let viewedSavedConfig = $state<SavedConfigEntry | null>(null);
  let showSavedViewModal = $state(false);
  let savedConfigToDelete = $state<SavedConfigSummary | null>(null);
  let isApplyingSavedId = $state<string | null>(null);
  let isDeletingSaved = $state(false);

  $effect(() => {
    isApplyingSaved = Boolean(isApplyingSavedId);
  });

  async function inspectSavedConfig(configId: string): Promise<void> {
    try {
      viewedSavedConfig = await gatewayConfigService.getSavedConfig(configId);
      showSavedViewModal = true;
    } catch (err: unknown) {
      notificationService.error(t('gateway.configReadFailed'), formatAppError(err));
    }
  }

  async function applySavedConfig(configId: string): Promise<void> {
    if (isApplyingSavedId || isRollingBack) return;
    isApplyingSavedId = configId;
    try {
      const outcome = await gatewayConfigService.applySavedConfig(configId);
      notificationService.success(
        t('gateway.saved.applySuccess'),
        formatRollbackOutcomeMessage(outcome, t)
      );
      await onSavedApplied(outcome.previous_snapshot_id ?? null);
    } catch (err: unknown) {
      notificationService.error(t('gateway.saved.applyFailed'), formatAppError(err));
    } finally {
      isApplyingSavedId = null;
    }
  }

  async function confirmDeleteSavedConfig(): Promise<void> {
    if (!savedConfigToDelete || isDeletingSaved) return;
    isDeletingSaved = true;
    try {
      await gatewayConfigService.deleteSavedConfig(savedConfigToDelete.id);
      notificationService.success(t('gateway.saved.deleteSuccess'), savedConfigToDelete.name);
      savedConfigToDelete = null;
      await onReloadSavedConfigs();
    } catch (err: unknown) {
      notificationService.error(t('gateway.saved.deleteFailed'), formatAppError(err));
    } finally {
      isDeletingSaved = false;
    }
  }
</script>

<!-- Named Saved Configurations -->
<div class="flex flex-col gap-2.5 border-t border-border-subtle pt-3.5">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <div class="flex flex-col gap-0.5">
      <span class="text-xs font-semibold uppercase tracking-wider text-muted-fg">
        {t('gateway.saved.title', { count: savedConfigs.length })}
      </span>
      <span class="text-xs text-secondary-fg">{t('gateway.saved.subtitle')}</span>
    </div>

    <div class="flex flex-wrap items-center gap-1.5">
      <Button
        variant="secondary"
        size="sm"
        onclick={() => {
          saveConfigMode = 'current';
          showSaveConfigModal = true;
        }}
      >
        <Icon name="plus" size={13} />
        <span>{t('gateway.saved.saveCurrentBtn')}</span>
      </Button>
      <Button
        variant="outline"
        size="sm"
        onclick={() => {
          saveConfigMode = 'custom';
          showSaveConfigModal = true;
        }}
      >
        <Icon name="file-code" size={13} />
        <span>{t('gateway.saved.newCustomBtn')}</span>
      </Button>
      <Tooltip text={t('common.refresh')}>
        <Button
          variant="ghost"
          size="icon"
          onclick={() => void onReloadSavedConfigs()}
          disabled={isLoadingSaved}
          ariaLabel={t('common.refresh')}
        >
          <Icon name="refresh-cw" size={13} class={cn(isLoadingSaved && 'animate-spin')} />
        </Button>
      </Tooltip>
    </div>
  </div>

  {#if savedConfigs.length === 0}
    <p class="m-0 py-1.5 text-xs text-muted-fg">{t('gateway.saved.empty')}</p>
  {:else}
    <div
      class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-sm)] border border-border-subtle bg-background"
    >
      {#each savedConfigs as cfg (cfg.id)}
        <div
          class={cn(
            'flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-xs transition-colors hover:bg-surface-hover/50',
            cfg.is_matching_active && 'bg-surface/60'
          )}
        >
          <div class="flex min-w-0 flex-1 flex-col gap-1">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-semibold text-foreground">{cfg.name}</span>
              <Badge variant="neutral" size="sm">
                {cfg.source_format === 'json' ? 'JSON' : 'Caddyfile'}
              </Badge>
              {#if cfg.is_matching_active}
                <Badge variant="success" size="sm" dot>
                  {t('gateway.saved.appliedBadge')}
                </Badge>
              {/if}
              {#if cfg.has_preserved_directives}
                <Badge variant="warning" size="sm">
                  {t('gateway.saved.hasExtraDirectives')}
                </Badge>
              {/if}
            </div>
            <div class="flex flex-wrap items-center gap-2.5 text-[11px] text-muted-fg">
              {#if cfg.description}
                <span class="truncate text-secondary-fg">{cfg.description}</span>
                <span>·</span>
              {/if}
              <span>
                {t('gateway.history.routesSummary', {
                  active: cfg.active_routes_count,
                  total: cfg.routes_count,
                })}
              </span>
              <span class="font-mono">
                {formatGatewayLocalTime(cfg.updated_at_epoch_s, localizationStore.locale)}
              </span>
            </div>
          </div>

          <div class="flex shrink-0 items-center gap-1.5">
            <Tooltip text={t('gateway.history.viewSnapshot')}>
              <Button
                variant="ghost"
                size="icon"
                ariaLabel={t('gateway.history.viewSnapshot')}
                onclick={() => void inspectSavedConfig(cfg.id)}
              >
                <Icon name="eye" size={13} />
              </Button>
            </Tooltip>
            <Button
              variant={cfg.is_matching_active ? 'secondary' : 'soft'}
              size="sm"
              loading={isApplyingSavedId === cfg.id}
              disabled={Boolean(isApplyingSavedId) || isRollingBack}
              onclick={() => void applySavedConfig(cfg.id)}
            >
              <Icon name="play" size={12} />
              <span>{t('gateway.saved.applyAction')}</span>
            </Button>
            <Tooltip text={t('gateway.saved.deleteAction')}>
              <Button
                variant="ghost"
                size="icon"
                class="text-muted-fg hover:text-danger-fg"
                ariaLabel={t('gateway.saved.deleteAction')}
                onclick={() => {
                  savedConfigToDelete = cfg;
                }}
              >
                <Icon name="trash" size={13} />
              </Button>
            </Tooltip>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>

<SavedConfigModal
  bind:open={showSaveConfigModal}
  mode={saveConfigMode}
  onsaved={async () => {
    await onReloadSavedConfigs();
  }}
/>

<!-- View Saved Config Modal -->
<Modal
  bind:open={showSavedViewModal}
  title={viewedSavedConfig
    ? t('gateway.saved.viewModalTitle', { name: viewedSavedConfig.name })
    : t('gateway.inspectConfig')}
  size="lg"
  onclose={() => {
    viewedSavedConfig = null;
  }}
>
  {#if viewedSavedConfig}
    <div class="flex flex-col gap-3">
      <div class="flex flex-wrap items-center gap-2 text-xs">
        <Badge variant="neutral" size="sm">
          {viewedSavedConfig.source_format === 'json' ? 'JSON' : 'Caddyfile'}
        </Badge>
        <span class="font-mono text-muted-fg">
          {formatGatewayLocalTime(viewedSavedConfig.updated_at_epoch_s, localizationStore.locale)}
        </span>
        {#if viewedSavedConfig.description}
          <span class="text-secondary-fg">{viewedSavedConfig.description}</span>
        {/if}
      </div>
      <div
        class="max-h-[380px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
      >
        <CodeHighlight
          code={viewedSavedConfig.raw_content}
          language={viewedSavedConfig.source_format === 'json' ? 'json' : 'caddyfile'}
        />
      </div>
    </div>
  {/if}
  {#snippet footer()}
    {#if viewedSavedConfig}
      <Button
        variant="soft"
        size="sm"
        loading={isApplyingSavedId === viewedSavedConfig.id}
        onclick={() => {
          const cfg = viewedSavedConfig;
          showSavedViewModal = false;
          if (cfg) void applySavedConfig(cfg.id);
        }}
      >
        <Icon name="play" size={13} />
        <span>{t('gateway.saved.applyAction')}</span>
      </Button>
    {/if}
    <Button
      variant="primary"
      size="sm"
      onclick={() => {
        showSavedViewModal = false;
      }}
    >
      {t('gateway.closeButton')}
    </Button>
  {/snippet}
</Modal>

<!-- Delete Saved Config Confirm Modal -->
<Modal
  open={Boolean(savedConfigToDelete)}
  title={savedConfigToDelete
    ? t('gateway.saved.deleteConfirmTitle', { name: savedConfigToDelete.name })
    : ''}
  description={t('gateway.saved.deleteConfirmDesc')}
  size="sm"
  onclose={() => {
    savedConfigToDelete = null;
  }}
>
  {#snippet footer()}
    <Button
      variant="secondary"
      size="sm"
      disabled={isDeletingSaved}
      onclick={() => {
        savedConfigToDelete = null;
      }}
    >
      {t('common.cancel')}
    </Button>
    <Button
      variant="danger"
      size="sm"
      loading={isDeletingSaved}
      onclick={() => void confirmDeleteSavedConfig()}
    >
      {t('common.delete')}
    </Button>
  {/snippet}
</Modal>
