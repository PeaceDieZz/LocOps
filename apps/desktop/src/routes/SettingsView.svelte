<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { t } from '../shared/i18n/localizationService.svelte';
  import { Button, CopyButton, Icon, Select } from '../shared/ui';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import AppearanceSettingsPanel from '../shared/settings/AppearanceSettingsPanel.svelte';
  import BackupSettingsPanel from '../shared/settings/BackupSettingsPanel.svelte';
  import LocalizationSettingsPanel from '../shared/settings/LocalizationSettingsPanel.svelte';
  import SystemSettingsPanel from '../shared/settings/SystemSettingsPanel.svelte';
  import { settingsService } from '../shared/settings/settingsService.svelte';
  import NetworkDiagnosticsPanel from '../shared/diagnostics/NetworkDiagnosticsPanel.svelte';
  import type { AppPathsInfo, StorageInfo, LogInfo } from '../types/domain';
  import type { PlatformCapabilities } from '../types/platform';
  import type { SelectOption } from '../types/tokens';

  const currentTab = $derived(navigationStore.settingsTab);
  const retentionOptions: SelectOption[] = $derived.by(() => {
    const base = [5, 10, 20, 50];
    const current = settingsService.settings.backupRetentionCount;
    const values = base.includes(current) ? base : [...base, current].sort((a, b) => a - b);
    return values.map((count) => ({
      value: String(count),
      label: t('settings.backup.retentionOption', { count }),
    }));
  });
  let appVersion = $state('');
  let appPaths = $state<AppPathsInfo | null>(null);
  let capabilities = $state<PlatformCapabilities | null>(null);
  let storageInfo = $state<StorageInfo | null>(null);
  let logInfo = $state<LogInfo | null>(null);
  let recentLogs = $state<string[]>([]);
  let isShowingLogs = $state(false);
  let isLoadingLogs = $state(false);

  async function checkVersion(): Promise<void> {
    try {
      appVersion = await invoke<string>('get_app_version');
    } catch {
      appVersion = '';
    }
  }

  async function loadAppPaths(): Promise<void> {
    try {
      appPaths = await invoke<AppPathsInfo>('app_get_paths');
    } catch {
      appPaths = null;
    }
  }

  async function loadCapabilities(): Promise<void> {
    try {
      capabilities = await invoke<PlatformCapabilities>('platform_get_capabilities');
    } catch {
      capabilities = null;
    }
  }

  async function loadStorageInfo(): Promise<void> {
    try {
      storageInfo = await invoke<StorageInfo>('storage_get_stats');
    } catch {
      storageInfo = null;
    }
  }

  async function loadLogInfo(): Promise<void> {
    try {
      logInfo = await invoke<LogInfo>('logging_get_info');
    } catch {
      logInfo = null;
    }
  }

  async function fetchRecentLogs(): Promise<void> {
    isLoadingLogs = true;
    try {
      recentLogs = await invoke<string[]>('logging_get_recent_logs', { limit: 100 });
      isShowingLogs = true;
    } catch {
      recentLogs = [];
    } finally {
      isLoadingLogs = false;
    }
  }

  function formatBytes(bytes: number): string {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  onMount(() => {
    void checkVersion();
    void loadAppPaths();
    void loadCapabilities();
    void loadStorageInfo();
    void loadLogInfo();
  });
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-settings"
  aria-labelledby="tab-settings"
>
  <div class="mx-auto flex max-w-[1040px] flex-col gap-6 pb-10">
    <header class="flex flex-col gap-1 border-b border-border-subtle pb-4">
      <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">
        {#if currentTab === 'appearance'}
          {t('settings.tab.appearance')}
        {:else if currentTab === 'localization'}
          {t('settings.tab.localization')}
        {:else if currentTab === 'system'}
          {t('settings.tab.system')}
        {:else if currentTab === 'storage'}
          {t('settings.tab.storage')}
        {:else if currentTab === 'diagnostics'}
          {t('settings.tab.diagnostics')}
        {/if}
      </h1>
      <p class="m-0 text-sm text-secondary-fg">
        {#if currentTab === 'appearance'}
          {t('settings.theme.description')}
        {:else if currentTab === 'localization'}
          {t('settings.locales.description')}
        {:else if currentTab === 'system'}
          {t('settings.system.description')}
        {:else if currentTab === 'storage'}
          {t('settings.description')}
        {:else if currentTab === 'diagnostics'}
          {t('settings.logs.description')}
        {/if}
      </p>
    </header>

    {#if currentTab === 'appearance'}
      <AppearanceSettingsPanel />
    {:else if currentTab === 'localization'}
      <LocalizationSettingsPanel />
    {:else if currentTab === 'system'}
      <SystemSettingsPanel />
    {:else if currentTab === 'storage'}
      <!-- Paths -->
      <section class="flex flex-col gap-3">
        <h3 class="m-0 text-sm font-semibold text-foreground">{t('settings.paths')}</h3>
        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface text-[13px]"
        >
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.appData')}</span>
            <div class="flex min-w-0 items-center gap-1.5">
              <code class="font-mono text-xs break-all text-muted-fg">
                {appPaths?.data_dir ?? '—'}
              </code>
              {#if appPaths?.data_dir}
                <CopyButton text={appPaths.data_dir} title={t('common.copyPath')} />
              {/if}
            </div>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.appConfig')}</span>
            <div class="flex min-w-0 items-center gap-1.5">
              <code class="font-mono text-xs break-all text-muted-fg">
                {appPaths?.config_dir ?? '—'}
              </code>
              {#if appPaths?.config_dir}
                <CopyButton text={appPaths.config_dir} title={t('common.copyPath')} />
              {/if}
            </div>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.appLogs')}</span>
            <div class="flex min-w-0 items-center gap-1.5">
              <code class="font-mono text-xs break-all text-muted-fg">
                {appPaths?.log_dir ?? logInfo?.log_dir ?? '—'}
              </code>
              {#if appPaths?.log_dir ?? logInfo?.log_dir}
                <CopyButton
                  text={appPaths?.log_dir ?? logInfo?.log_dir ?? ''}
                  title={t('common.copyPath')}
                />
              {/if}
            </div>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.appCache')}</span>
            <div class="flex min-w-0 items-center gap-1.5">
              <code class="font-mono text-xs break-all text-muted-fg">
                {appPaths?.cache_dir ?? '—'}
              </code>
              {#if appPaths?.cache_dir}
                <CopyButton text={appPaths.cache_dir} title={t('common.copyPath')} />
              {/if}
            </div>
          </div>
          {#if appPaths?.bundled_caddy_dir}
            <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
              <span class="font-medium text-secondary-fg">{t('settings.bundledCaddyDir')}</span>
              <div class="flex min-w-0 items-center gap-1.5">
                <code class="font-mono text-xs break-all text-muted-fg">
                  {appPaths.bundled_caddy_dir}
                </code>
                <CopyButton text={appPaths.bundled_caddy_dir} title={t('common.copyPath')} />
              </div>
            </div>
          {/if}
        </div>
      </section>

      <!-- Storage & SQLite Database -->
      <section class="flex flex-col gap-3">
        <h3 class="m-0 text-sm font-semibold text-foreground">
          {t('settings.storage.title')}
        </h3>
        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface text-[13px]"
        >
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.storage.engine')}</span>
            <span class="font-mono text-xs text-muted-fg">
              {t('settings.storage.engineValue')}
            </span>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div class="flex flex-col gap-0.5">
              <span class="font-medium text-secondary-fg">
                {t('settings.backup.retentionLabel')}
              </span>
              <span class="text-xs text-muted-fg">{t('settings.backup.retentionHint')}</span>
            </div>
            <div class="w-44 shrink-0">
              <Select
                size="sm"
                testId="settings-backup-retention-select"
                ariaLabel={t('settings.backup.retentionLabel')}
                value={String(settingsService.settings.backupRetentionCount)}
                items={retentionOptions}
                onchange={(next) => {
                  const parsed = Number(next);
                  if (Number.isInteger(parsed)) {
                    void settingsService.patchSettings({ backupRetentionCount: parsed });
                  }
                }}
              />
            </div>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.storage.dbPath')}</span>
            <div class="flex min-w-0 items-center gap-1.5">
              <code class="font-mono text-xs break-all text-muted-fg">
                {storageInfo?.db_path ?? appPaths?.database_path ?? '—'}
              </code>
              {#if storageInfo?.db_path ?? appPaths?.database_path}
                <CopyButton
                  text={storageInfo?.db_path ?? appPaths?.database_path ?? ''}
                  title={t('common.copyPath')}
                />
              {/if}
            </div>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.storage.storedEntities')}
            </span>
            <span class="font-mono text-xs text-foreground" data-testid="storage-counts">
              {storageInfo
                ? t('settings.storage.storedEntitiesValue', {
                    projects: storageInfo.projects_count,
                    routes: storageInfo.routes_count,
                  })
                : '—'}
            </span>
          </div>
        </div>
      </section>

      <BackupSettingsPanel
        onRestored={() => {
          void loadStorageInfo();
        }}
      />
    {:else if currentTab === 'diagnostics'}
      <NetworkDiagnosticsPanel />

      <!-- Logs -->
      <section class="flex flex-col gap-3">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <h3 class="m-0 text-sm font-semibold text-foreground">{t('settings.logs.title')}</h3>
          <div class="flex items-center gap-2">
            <Button variant="secondary" size="sm" onclick={loadLogInfo} testId="refresh-logs-btn">
              <Icon name="refresh-cw" size={13} />
              <span>{t('settings.logs.refresh')}</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              onclick={fetchRecentLogs}
              disabled={isLoadingLogs}
              loading={isLoadingLogs}
              testId="view-recent-logs-btn"
            >
              <Icon name="terminal" size={13} />
              <span>{t('settings.logs.viewRecent')}</span>
            </Button>
          </div>
        </div>

        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface text-[13px]"
        >
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.appLogs')}</span>
            <code class="font-mono text-xs break-all text-muted-fg">
              {logInfo?.log_dir ?? appPaths?.log_dir ?? '—'}
            </code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.logs.active')}</span>
            <code class="font-mono text-xs text-foreground">
              {logInfo?.active_file ? logInfo.active_file : 'locops.log'}
            </code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">{t('settings.logs.size')}</span>
            <span class="font-mono text-xs text-foreground">
              {logInfo
                ? t('settings.logs.filesSummary', {
                    count: logInfo.file_count,
                    size: formatBytes(logInfo.total_size_bytes),
                  })
                : t('settings.logs.filesSummary', { count: 0, size: '0 B' })}
            </span>
          </div>
        </div>

        {#if isShowingLogs}
          <div
            class="max-h-[340px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background p-3.5"
          >
            {#if recentLogs.length === 0}
              <div class="py-4 text-center text-xs text-muted-fg">{t('settings.logs.empty')}</div>
            {:else}
              <pre class="m-0 font-mono text-xs leading-relaxed text-secondary-fg">{recentLogs.join(
                  '\n'
                )}</pre>
            {/if}
          </div>
        {/if}
      </section>

      <!-- Environment Diagnostics -->
      <section class="flex flex-col gap-3">
        <h3 class="m-0 text-sm font-semibold text-foreground">
          {t('settings.diagnostics.envTitle')}
        </h3>
        <div
          class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-surface text-[13px]"
        >
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.diagnostics.appVersion')}
            </span>
            <code class="font-mono text-xs text-foreground" data-testid="settings-version">
              {appVersion || __APP_VERSION__}
            </code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.diagnostics.identifier')}
            </span>
            <code class="font-mono text-xs text-muted-fg">com.locops.desktop</code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.diagnostics.osLabel')}
            </span>
            <code class="font-mono text-xs text-foreground">
              {capabilities
                ? `${capabilities.platform === 'windows' ? 'Windows' : capabilities.platform === 'linux' ? 'Linux' : capabilities.platform} (${capabilities.os_version}, ${capabilities.os_arch})`
                : '—'}
            </code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.diagnostics.firewallBackendLabel')}
            </span>
            <code class="font-mono text-xs text-muted-fg">
              {capabilities?.firewall_backend ?? '—'}
            </code>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <span class="font-medium text-secondary-fg">
              {t('settings.diagnostics.helperLabel')}
            </span>
            <code class="font-mono text-xs text-foreground">
              {capabilities
                ? capabilities.has_privileged_helper
                  ? t('settings.diagnostics.available')
                  : t('settings.diagnostics.unavailable')
                : '—'}
            </code>
          </div>
        </div>
      </section>
    {/if}
  </div>
</div>
