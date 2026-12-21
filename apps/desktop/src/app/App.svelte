<script lang="ts">
  import { onMount } from 'svelte';
  import Shell from '../shared/layout/Shell.svelte';
  import { settingsService } from '../shared/settings/settingsService.svelte';
  import { localizationStore, t } from '../shared/i18n/localizationService.svelte';
  import { themeStore } from '../shared/theme';
  import { Button, Icon, densityStore } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { updaterService } from '../shared/updater/updaterService.svelte';
  import type { AppSettings } from '../types/settings';
  import type { DensityMode } from '../types/tokens';

  onMount(() => {
    void settingsService.checkStorageHealth();

    let active = true;
    let unlistenSettingsUpdated: (() => void) | null = null;
    void (async () => {
      const [loaded] = await Promise.all([
        settingsService.initialize(),
        localizationStore.loadCatalog(),
      ]);
      if (!active) return;

      await localizationStore.switchLocale(loaded.locale, false);
      await themeStore.applyTheme(loaded.themeId, false, false);
      const validDensity: DensityMode = loaded.density === 'compact' ? 'compact' : 'comfortable';
      densityStore.setDensity(validDensity, false);
      notificationService.hydrateFromAppSettings(loaded);

      if (loaded.checkUpdatesOnStartup) {
        void updaterService.checkForUpdates(true);
      }

      if (!active) return;
      if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
        const { listen } = await import('@tauri-apps/api/event');
        if (active) {
          unlistenSettingsUpdated = await listen<AppSettings>(
            'locops://settings-updated',
            (event) => {
              if (!event.payload) return;
              settingsService.applyExternalUpdate(event.payload);
              notificationService.hydrateFromAppSettings(event.payload, false);
            }
          );
        }
      }
      if (!active) return;
      localizationStore.setOnLocaleChange((locale) => {
        void settingsService.patchSettings({ locale });
      });
      themeStore.setOnThemeChange((themeId) => {
        void settingsService.patchSettings({ themeId });
      });
      densityStore.setOnDensityChange((density) => {
        void settingsService.patchSettings({ density });
      });
      notificationService.setOnSettingsChange((s) => {
        void settingsService.patchSettings({
          minimizeToTray: s.minimize_to_tray,
          notifications: {
            desktopAlerts: s.enable_desktop_notifications,
            gatewayEvents: s.notify_gateway_status,
            projectEvents: s.notify_project_events,
          },
        });
      });
    })();

    return () => {
      active = false;
      unlistenSettingsUpdated?.();
      localizationStore.setOnLocaleChange(null);
      themeStore.setOnThemeChange(null);
      densityStore.setOnDensityChange(null);
      notificationService.setOnSettingsChange(null);
    };
  });
</script>

{#if settingsService.storageHealth && !settingsService.storageHealth.ready}
  <div
    class="flex min-h-screen items-center justify-center bg-canvas p-6 text-foreground"
    role="alertdialog"
    aria-modal="true"
    aria-labelledby="recovery-title"
  >
    <div
      class="flex w-full max-w-[540px] flex-col gap-4 rounded-[var(--radius-lg)] border border-border bg-elevated p-6 shadow-[var(--shadow-lg)]"
    >
      <div class="flex items-start gap-3">
        <div
          class="flex size-10 shrink-0 items-center justify-center rounded-[var(--radius-md)] border border-danger-border bg-danger-bg text-danger-fg"
        >
          <Icon name="alert-triangle" size={20} />
        </div>
        <div class="flex flex-col gap-1">
          <h1 id="recovery-title" class="m-0 text-lg font-semibold text-foreground">
            {t('recovery.title')}
          </h1>
          <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">
            {t('recovery.subtitle')}
          </p>
        </div>
      </div>

      <div
        class="flex flex-col gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background p-3.5 text-xs break-words"
      >
        <div class="flex flex-col gap-1">
          <span class="font-semibold text-muted-fg">{t('recovery.dbPath')}:</span>
          <code class="font-mono text-foreground">{settingsService.storageHealth.dbPath}</code>
        </div>
        <p class="m-0 text-secondary-fg" data-testid="recovery-available-backups">
          {#if settingsService.storageHealth.availableBackups.length > 0}
            {t('recovery.availableBackups', {
              count: settingsService.storageHealth.availableBackups.length,
              latest: settingsService.storageHealth.availableBackups[0] ?? '',
            })}
          {:else}
            {t('recovery.availableBackupsNone')}
          {/if}
        </p>
        {#if settingsService.storageHealth.errorMessage}
          <div class="flex flex-col gap-1 pt-1">
            <span class="font-semibold text-muted-fg">{t('recovery.errorLabel')}:</span>
            <p class="m-0 font-mono text-danger-fg">
              {settingsService.storageHealth.errorMessage}
            </p>
          </div>
        {/if}
        {#if settingsService.recoveryError}
          <p class="m-0 font-mono text-danger-fg">{settingsService.recoveryError}</p>
        {/if}
      </div>

      <div class="flex flex-wrap justify-end gap-2.5 pt-1">
        {#if settingsService.storageHealth.availableBackups.length > 0}
          <Button
            variant="primary"
            disabled={settingsService.isRecovering}
            loading={settingsService.isRecovering}
            onclick={() => void settingsService.restoreLatestBackup()}
          >
            {settingsService.isRecovering ? t('recovery.working') : t('recovery.restoreBackup')}
          </Button>
        {/if}
        <Button
          variant="secondary"
          disabled={settingsService.isRecovering}
          onclick={() => void settingsService.reinitializeFresh()}
        >
          {settingsService.isRecovering ? t('recovery.working') : t('recovery.reinitializeFresh')}
        </Button>
      </div>
    </div>
  </div>
{:else}
  <Shell />
{/if}
