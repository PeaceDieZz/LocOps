<script lang="ts">
  import { CheckCircle2, Play } from '@lucide/svelte';
  import { formatMessage } from '../../i18n/messages';
  import type { InstallerLocale, InstallScope } from '../../types/installer';

  interface Props {
    mode: 'progress' | 'finish';
    locale: InstallerLocale;
    targetVersion: string;
    terminalStatus: 'running' | 'done' | 'error' | 'cancelled';
    errorMessage: string | null;
    progressPercent: number;
    progressStep: string;
    progressLogs: string[];
    finishedInstallDir: string;
    scope: InstallScope;
    installCaddy: boolean;
    effectiveServiceEnabled: boolean;
    shortcutsSummary: string;
    launchAfterFinish?: boolean;
  }

  let {
    mode,
    locale,
    targetVersion,
    terminalStatus,
    errorMessage,
    progressPercent,
    progressStep,
    progressLogs,
    finishedInstallDir,
    scope,
    installCaddy,
    effectiveServiceEnabled,
    shortcutsSummary,
    launchAfterFinish = $bindable(true),
  }: Props = $props();

  let logContainerEl = $state<HTMLDivElement | null>(null);

  $effect(() => {
    const _logCount = progressLogs.length;
    void _logCount;
    if (mode === 'progress' && logContainerEl) {
      logContainerEl.scrollTop = logContainerEl.scrollHeight;
    }
  });

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }
</script>

{#if mode === 'progress'}
  <div class="flex min-h-0 flex-1 flex-col gap-2.5">
    <div>
      <h1 class="text-xl font-semibold text-foreground">
        {#if terminalStatus === 'cancelled'}
          {t('progress.cancelledTitle')}
        {:else if terminalStatus === 'error'}
          {t('progress.errorTitle')}
        {:else}
          {t('progress.installingTitle', { version: targetVersion })}
        {/if}
      </h1>
      <p class="mt-0.5 text-[13px] text-secondary-fg">
        {#if terminalStatus === 'cancelled'}
          {t('progress.cancelledDesc')}
        {:else if terminalStatus === 'error' && errorMessage}
          {errorMessage}
        {:else}
          {progressStep}
        {/if}
      </p>
    </div>

    <div class="flex items-center gap-3">
      <div class="h-2.5 flex-1 overflow-hidden rounded-full bg-surface-hover">
        <div
          class="h-full rounded-full transition-all duration-200 {terminalStatus === 'error' ||
          terminalStatus === 'cancelled'
            ? 'bg-danger-fg'
            : 'bg-accent'}"
          style="width: {progressPercent}%"
        ></div>
      </div>
      <span class="w-10 text-right font-mono text-xs text-muted-fg">{progressPercent}%</span>
    </div>

    <div class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
      {t('progress.logHeading')}
    </div>

    <div
      bind:this={logContainerEl}
      class="min-h-0 flex-1 overflow-y-auto rounded-lg border border-border-subtle bg-canvas p-3 font-mono text-xs text-secondary-fg select-text"
    >
      {#if progressLogs.length === 0}
        <div class="text-muted-fg">{t('progress.waitingLogs')}</div>
      {:else}
        {#each progressLogs as line, idx (idx)}
          <div class="leading-relaxed break-all">{line}</div>
        {/each}
      {/if}
    </div>
  </div>
{:else}
  <div class="my-auto flex flex-col gap-4">
    <div class="flex items-center gap-3.5">
      <div
        class="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-success-border bg-success-bg text-success-fg"
      >
        <CheckCircle2 class="h-6 w-6" />
      </div>
      <div class="min-w-0">
        <h1 class="text-2xl font-semibold text-foreground">
          {t('finish.title', { version: targetVersion })}
        </h1>
        <p class="mt-0.5 truncate text-[13px] text-secondary-fg" title={finishedInstallDir}>
          {t('finish.subtitle', { dir: finishedInstallDir })}
        </p>
      </div>
    </div>

    <div class="rounded-xl border border-border-subtle bg-surface/75 px-4 py-3 text-xs">
      <div class="mb-2.5 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
        {t('finish.summaryHeading')}
      </div>
      <div class="grid gap-2">
        <div class="flex items-center justify-between gap-4">
          <span class="text-muted-fg">{t('finish.summaryPath')}:</span>
          <span
            class="truncate font-mono font-medium text-foreground select-text"
            title={finishedInstallDir}
          >
            {finishedInstallDir}
          </span>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-muted-fg">{t('finish.summaryScope')}:</span>
          <span class="font-medium text-foreground">
            {t(
              scope === 'all_users' ? 'maintenance.scopeAllUsers' : 'maintenance.scopeCurrentUser'
            )}
          </span>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-muted-fg">{t('finish.summaryCaddy')}:</span>
          <span class={installCaddy ? 'font-medium text-success-fg' : 'text-muted-fg'}>
            {t(installCaddy ? 'finish.valueIncluded' : 'finish.valueSkipped')}
          </span>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-muted-fg">{t('finish.summaryService')}:</span>
          <span class={effectiveServiceEnabled ? 'font-medium text-success-fg' : 'text-muted-fg'}>
            {t(effectiveServiceEnabled ? 'finish.valueRegistered' : 'finish.valueNotRegistered')}
          </span>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-muted-fg">{t('finish.summaryShortcuts')}:</span>
          <span class="font-medium text-foreground">{shortcutsSummary}</span>
        </div>
      </div>
    </div>

    <label
      class="flex cursor-pointer items-center gap-2.5 rounded-lg border border-border bg-surface p-3.5 text-sm text-foreground hover:bg-surface-hover"
    >
      <input type="checkbox" bind:checked={launchAfterFinish} class="h-4 w-4 accent-accent" />
      <Play class="h-4 w-4 text-accent" />
      <span>{t('finish.launchCheck')}</span>
    </label>

    {#if errorMessage}
      <div class="text-[13px] text-danger-fg">{errorMessage}</div>
    {/if}
  </div>
{/if}
