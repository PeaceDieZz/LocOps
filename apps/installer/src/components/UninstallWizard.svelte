<script lang="ts">
  import { AlertTriangle, CheckCircle2, ShieldAlert } from '@lucide/svelte';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import { closeInstallerWindow, listenInstallerProgress, runUninstall } from '../api/installerApi';
  import { formatMessage } from '../i18n/messages';
  import { canSubmitUninstall, createSafeDefaultUninstallPlan } from '../lib/wizardState';
  import type {
    InstallerLocale,
    InstallerProgressEvent,
    UninstallArtifactsInfo,
  } from '../types/installer';
  import WizardStepper from './WizardStepper.svelte';
  import type { StepperItem } from '../types/wizard';

  interface Props {
    artifacts: UninstallArtifactsInfo;
    locale: InstallerLocale;
    onBusyChange: (busy: boolean) => void;
    onBackToMaintenance?: () => void;
  }

  let { artifacts, locale, onBusyChange, onBackToMaintenance }: Props = $props();

  const initial = untrack(() => createSafeDefaultUninstallPlan(artifacts, locale));
  let removeAppData = $state<boolean>(initial.removeAppData);
  let appDataDeleteConfirmed = $state<boolean>(false);
  let removeCaddyService = $state<boolean>(initial.removeCaddyService);
  let removeBundledCaddy = $state<boolean>(initial.removeBundledCaddy);
  let removeFirewallRules = $state<boolean>(initial.removeFirewallRules);
  let revokeLocalCa = $state<boolean>(initial.revokeLocalCa);
  let removeManagedHostsEntries = $state<boolean>(initial.removeManagedHostsEntries);

  let step = $state<'confirm' | 'progress' | 'done'>('confirm');
  let progressPercent = $state<number>(0);
  let progressStep = $state<string>('');
  let progressLogs = $state<string[]>([]);
  let logContainerEl = $state<HTMLDivElement | null>(null);
  let terminalStatus = $state<'running' | 'done' | 'error' | 'cancelled'>('running');
  let errorMessage = $state<string | null>(null);
  let appDataConfirmEl = $state<HTMLLabelElement | null>(null);
  let unlisten: (() => void) | null = null;

  const stepperItems = $derived<StepperItem[]>([
    { id: 'confirm', label: t('step.uninstallOptions') },
    { id: 'progress', label: t('step.uninstallProgress') },
    { id: 'done', label: t('step.finish') },
  ]);

  $effect(() => {
    const _logCount = progressLogs.length;
    void _logCount;
    if (step === 'progress' && logContainerEl) {
      logContainerEl.scrollTop = logContainerEl.scrollHeight;
    }
  });

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }

  async function startUninstall() {
    if (!canSubmitUninstall(removeAppData, appDataDeleteConfirmed)) return;
    step = 'progress';
    terminalStatus = 'running';
    progressPercent = 5;
    progressStep = t('loading.context');
    progressLogs = [];
    errorMessage = null;
    onBusyChange(true);

    try {
      await runUninstall({
        installDir: artifacts.installDir,
        isAllUsers: artifacts.isAllUsers,
        removeAppData,
        removeCaddyService,
        removeBundledCaddy,
        removeFirewallRules,
        revokeLocalCa,
        removeManagedHostsEntries,
        language: locale,
      });
    } catch (err) {
      terminalStatus = 'error';
      errorMessage = String(err);
      onBusyChange(false);
    }
  }

  function handleProgress(ev: InstallerProgressEvent) {
    if (ev.phase !== 'uninstall') return;
    progressPercent = ev.percent;
    progressStep = ev.step;
    if (ev.logLine) {
      progressLogs = [...progressLogs, ev.logLine];
    }

    if (ev.status === 'done') {
      terminalStatus = 'done';
      onBusyChange(false);
      step = 'done';
    } else if (ev.status === 'cancelled') {
      terminalStatus = 'cancelled';
      errorMessage = ev.errorMessage;
      onBusyChange(false);
    } else if (ev.status === 'error') {
      terminalStatus = 'error';
      errorMessage = ev.errorMessage;
      onBusyChange(false);
    }
  }

  onMount(async () => {
    unlisten = await listenInstallerProgress(handleProgress);
  });

  onDestroy(() => {
    if (unlisten) unlisten();
  });
</script>

<div class="flex min-h-0 flex-1 flex-col">
  <WizardStepper
    steps={stepperItems}
    currentStepId={step}
    allCompleted={step === 'done'}
    ariaLabel={t('stepper.progress')}
  />

  <div class="flex min-h-0 flex-1 flex-col justify-between px-5 pt-4 pb-5">
    <div
      class="flex min-h-0 flex-1 flex-col gap-3 {step === 'progress' || step === 'done'
        ? 'overflow-hidden'
        : 'overflow-y-auto pr-0.5'}"
    >
      {#if step === 'confirm'}
        <div class="flex flex-col gap-0.5">
          <h1 class="text-xl font-semibold text-foreground">{t('uninstall.title')}</h1>
          <p class="font-mono text-xs text-muted-fg">
            {t('uninstall.subtitle', { dir: artifacts.installDir })}
          </p>
        </div>

        <div
          class="flex items-start gap-2.5 rounded-lg border border-success-border bg-success-bg p-3 text-[13px] text-success-fg"
        >
          <CheckCircle2 class="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <div class="font-semibold">{t('uninstall.preserveBannerTitle')}</div>
            <div class="mt-0.5 text-xs text-secondary-fg">
              {t('uninstall.preserveBannerDesc')}
            </div>
          </div>
        </div>

        <div class="text-xs font-semibold tracking-wider text-muted-fg uppercase">
          {t('uninstall.optionalHeading')}
        </div>

        <div class="grid gap-2">
          {#if artifacts.hasCaddyService}
            <label
              class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                bind:checked={removeCaddyService}
                class="mt-0.5 h-4 w-4 accent-accent"
              />
              <div class="flex-1">
                <div class="text-sm font-semibold text-foreground">
                  {t('uninstall.optCaddyServiceTitle')}
                </div>
                <div class="text-[13px] text-muted-fg">{t('uninstall.optCaddyServiceDesc')}</div>
              </div>
            </label>
          {/if}

          {#if artifacts.hasBundledCaddy}
            <label
              class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                bind:checked={removeBundledCaddy}
                class="mt-0.5 h-4 w-4 accent-accent"
              />
              <div class="flex-1">
                <div class="text-sm font-semibold text-foreground">
                  {t('uninstall.optCaddyFilesTitle')}
                </div>
                <div class="text-[13px] text-muted-fg">{t('uninstall.optCaddyFilesDesc')}</div>
              </div>
            </label>
          {/if}

          {#if artifacts.hasFirewallRules}
            <label
              class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                bind:checked={removeFirewallRules}
                class="mt-0.5 h-4 w-4 accent-accent"
              />
              <div class="flex-1">
                <div class="text-sm font-semibold text-foreground">
                  {t('uninstall.optFirewallTitle')}
                </div>
                <div class="text-[13px] text-muted-fg">{t('uninstall.optFirewallDesc')}</div>
              </div>
            </label>
          {/if}

          {#if artifacts.hasUserCaCert || artifacts.hasMachineCaCert}
            <label
              class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                bind:checked={revokeLocalCa}
                class="mt-0.5 h-4 w-4 accent-accent"
              />
              <div class="flex-1">
                <div class="text-sm font-semibold text-foreground">
                  {t('uninstall.optCaTrustTitle')}
                </div>
                <div class="text-[13px] text-muted-fg">{t('uninstall.optCaTrustDesc')}</div>
              </div>
            </label>
          {/if}

          {#if (artifacts.managedHostsEntries ?? 0) > 0}
            <label
              class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                bind:checked={removeManagedHostsEntries}
                class="mt-0.5 h-4 w-4 accent-accent"
              />
              <div class="flex-1">
                <div class="text-sm font-semibold text-foreground">
                  {t('uninstall.optManagedHostsTitle', {
                    count: artifacts.managedHostsEntries ?? 0,
                  })}
                </div>
                <div class="text-[13px] text-muted-fg">{t('uninstall.optManagedHostsDesc')}</div>
              </div>
            </label>
          {/if}

          {#if artifacts.hasAppData}
            <div
              class="rounded-lg border p-3 transition-colors {removeAppData
                ? 'border-danger-border bg-danger-bg/60'
                : 'border-border bg-surface'}"
            >
              <label class="flex cursor-pointer items-start gap-3">
                <input
                  type="checkbox"
                  bind:checked={removeAppData}
                  onchange={() => {
                    if (removeAppData) {
                      void tick().then(() => {
                        appDataConfirmEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                      });
                    } else {
                      appDataDeleteConfirmed = false;
                    }
                  }}
                  class="mt-0.5 h-4 w-4 accent-danger-fg"
                />
                <div class="flex-1">
                  <div class="flex items-center gap-1.5 text-sm font-semibold text-foreground">
                    <ShieldAlert class="h-4 w-4 text-danger-fg" />
                    <span>{t('uninstall.optAppDataTitle')}</span>
                  </div>
                  <div class="text-[13px] text-muted-fg">{t('uninstall.optAppDataDesc')}</div>
                </div>
              </label>

              {#if removeAppData}
                <label
                  bind:this={appDataConfirmEl}
                  class="mt-2.5 ml-6 flex cursor-pointer items-start gap-2 rounded border border-danger-border/60 bg-canvas/70 p-2.5 text-xs text-danger-fg"
                >
                  <input
                    type="checkbox"
                    bind:checked={appDataDeleteConfirmed}
                    class="mt-0.5 h-4 w-4 accent-danger-fg"
                  />
                  <span>{t('uninstall.optAppDataConfirm')}</span>
                </label>
              {/if}
            </div>
          {/if}
        </div>
      {:else if step === 'progress'}
        <div class="flex min-h-0 flex-1 flex-col gap-2.5">
          <div>
            <h1 class="text-xl font-semibold text-foreground">
              {#if terminalStatus === 'cancelled'}
                {t('progress.cancelledTitle')}
              {:else if terminalStatus === 'error'}
                {t('progress.errorTitle')}
              {:else}
                {t('progress.uninstallingTitle')}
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
                class="h-full rounded-full transition-all duration-200 {terminalStatus ===
                  'error' || terminalStatus === 'cancelled'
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
      {:else if step === 'done'}
        <div class="flex min-h-0 flex-1 flex-col gap-3">
          <div class="flex items-center gap-3.5">
            <div
              class="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-success-border bg-success-bg text-success-fg"
            >
              <CheckCircle2 class="h-6 w-6" />
            </div>
            <div>
              <h1 class="text-2xl font-semibold text-foreground">{t('uninstall.doneTitle')}</h1>
              <p class="mt-0.5 text-[13px] text-secondary-fg">{t('uninstall.doneDesc')}</p>
            </div>
          </div>

          <div class="rounded-xl border border-border-subtle bg-surface/75 px-4 py-3 text-xs">
            <div class="mb-2 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
              {t('uninstall.doneSummaryHeading')}
            </div>
            <ul class="grid gap-1.5 text-secondary-fg">
              <li class="flex items-center gap-2">
                <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                <span>{t('uninstall.doneItemCore')}</span>
              </li>
              {#if removeCaddyService}
                <li class="flex items-center gap-2">
                  <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                  <span>{t('uninstall.doneItemCaddyService')}</span>
                </li>
              {/if}
              {#if removeBundledCaddy}
                <li class="flex items-center gap-2">
                  <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                  <span>{t('uninstall.doneItemCaddyFiles')}</span>
                </li>
              {/if}
              {#if removeFirewallRules}
                <li class="flex items-center gap-2">
                  <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                  <span>{t('uninstall.doneItemFirewall')}</span>
                </li>
              {/if}
              {#if revokeLocalCa}
                <li class="flex items-center gap-2">
                  <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                  <span>{t('uninstall.doneItemCa')}</span>
                </li>
              {/if}
              {#if removeManagedHostsEntries}
                <li class="flex items-center gap-2">
                  <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-success-fg" />
                  <span>{t('uninstall.doneItemManagedHosts')}</span>
                </li>
              {/if}
              <li
                class="flex items-center gap-2 border-t border-border-subtle/70 pt-1.5 {removeAppData
                  ? 'text-warning-fg'
                  : 'text-success-fg'}"
              >
                <CheckCircle2 class="h-3.5 w-3.5 shrink-0" />
                <span>
                  {t(
                    removeAppData
                      ? 'uninstall.doneItemAppDataRemoved'
                      : 'uninstall.doneItemAppDataKept'
                  )}
                </span>
              </li>
            </ul>
          </div>

          {#if progressLogs.length > 0}
            <div
              class="min-h-0 flex-1 overflow-y-auto rounded-lg border border-border-subtle bg-canvas p-3 font-mono text-xs text-secondary-fg select-text"
            >
              {#each progressLogs as line, idx (idx)}
                <div class="leading-relaxed break-all">{line}</div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}
    </div>

    <footer class="mt-3.5 flex items-center justify-between border-t border-border-subtle pt-3.5">
      <div>
        {#if step === 'confirm' && onBackToMaintenance}
          <button
            type="button"
            onclick={onBackToMaintenance}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover"
          >
            {t('nav.back')}
          </button>
        {:else if step === 'progress' && (terminalStatus === 'error' || terminalStatus === 'cancelled')}
          <button
            type="button"
            onclick={() => (step = 'confirm')}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover"
          >
            {t('nav.back')}
          </button>
        {/if}
      </div>

      <div class="flex items-center gap-2.5">
        {#if step === 'confirm'}
          {#if removeAppData && !appDataDeleteConfirmed}
            <span class="text-xs text-warning-fg">{t('uninstall.confirmDataRequiredHint')}</span>
          {/if}
          <button
            type="button"
            onclick={() => void closeInstallerWindow()}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover"
          >
            {t('nav.cancel')}
          </button>
          <button
            type="button"
            disabled={!canSubmitUninstall(removeAppData, appDataDeleteConfirmed)}
            onclick={() => void startUninstall()}
            class="inline-flex items-center gap-1.5 rounded-lg bg-danger-fg px-5 py-2 text-sm font-semibold text-white transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            <AlertTriangle class="h-4 w-4" />
            <span>{t('nav.uninstall')}</span>
          </button>
        {:else if step === 'progress'}
          {#if terminalStatus === 'error' || terminalStatus === 'cancelled'}
            <button
              type="button"
              onclick={() => void startUninstall()}
              class="rounded-lg bg-danger-fg px-5 py-2 text-sm font-semibold text-white"
            >
              {t('nav.retry')}
            </button>
          {/if}
        {:else if step === 'done'}
          <button
            type="button"
            onclick={() => void closeInstallerWindow()}
            class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg hover:bg-accent-hover"
          >
            {t('nav.finish')}
          </button>
        {/if}
      </div>
    </footer>
  </div>
</div>
