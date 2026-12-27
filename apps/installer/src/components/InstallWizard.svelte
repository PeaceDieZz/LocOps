<script lang="ts">
  import { AlertTriangle, Globe, Layers, ShieldCheck } from '@lucide/svelte';
  import { onDestroy, onMount, untrack } from 'svelte';
  import {
    closeInstallerWindow,
    launchInstalledApp,
    listenInstallerProgress,
    pickInstallDirectory,
    runInstall,
    validateInstallPath,
  } from '../api/installerApi';
  import { formatMessage } from '../i18n/messages';
  import {
    appendAppFolderIfMissing,
    resolveDefaultInstallDefaults,
    resolveInitialInstallStep,
    type InstallWizardStep,
  } from '../lib/wizardState';
  import type {
    InstallerContextSnapshot,
    InstallerLocale,
    InstallerProgressEvent,
    InstallScope,
  } from '../types/installer';
  import WizardStepper from './WizardStepper.svelte';
  import InstallMaintenanceStep from './install/InstallMaintenanceStep.svelte';
  import InstallScopeStep from './install/InstallScopeStep.svelte';
  import InstallComponentsStep from './install/InstallComponentsStep.svelte';
  import InstallProgressStep from './install/InstallProgressStep.svelte';
  import type { StepperItem } from '../types/wizard';

  interface Props {
    context: InstallerContextSnapshot;
    locale: InstallerLocale;
    onBusyChange: (busy: boolean) => void;
    onSwitchToUninstall: () => void;
  }

  let { context, locale, onBusyChange, onSwitchToUninstall }: Props = $props();

  const targetVersion = $derived(context.payloadVersion ?? context.appVersion);

  const initialDefaults = untrack(() => resolveDefaultInstallDefaults(context));
  let step = $state<InstallWizardStep>(untrack(() => resolveInitialInstallStep(context)));
  let scope = $state<InstallScope>(initialDefaults.scope);
  let installDir = $state<string>(initialDefaults.installDir);
  let installCaddy = $state<boolean>(initialDefaults.installCaddy);
  let installCaddyService = $state<boolean>(initialDefaults.installCaddyService);
  let createStartMenuShortcut = $state<boolean>(true);
  let createDesktopShortcut = $state<boolean>(true);
  let launchAfterFinish = $state<boolean>(true);
  let downgradeAcknowledged = $state<boolean>(false);

  let pathError = $state<string | null>(null);
  let progressPercent = $state<number>(0);
  let progressStep = $state<string>('');
  let progressLogs = $state<string[]>([]);
  let terminalStatus = $state<'running' | 'done' | 'error' | 'cancelled'>('running');
  let errorMessage = $state<string | null>(null);
  let finishedInstallDir = $state<string>(initialDefaults.installDir);
  let finishReady = $state<boolean>(false);

  let finishReadyTimer: ReturnType<typeof setTimeout> | null = null;
  let unlisten: (() => void) | null = null;

  const stepperItems = $derived<StepperItem[]>(
    context.existingInstall
      ? [
          { id: 'maintenance', label: t('step.maintenance') },
          { id: 'components', label: t('step.components') },
          { id: 'progress', label: t('step.update') },
          { id: 'finish', label: t('step.finish') },
        ]
      : [
          { id: 'welcome', label: t('step.welcome') },
          { id: 'scope', label: t('step.scope') },
          { id: 'components', label: t('step.components') },
          { id: 'progress', label: t('step.install') },
          { id: 'finish', label: t('step.finish') },
        ]
  );

  const shortcutsSummary = $derived.by(() => {
    if (createStartMenuShortcut && createDesktopShortcut) return t('finish.shortcutsBoth');
    if (createStartMenuShortcut) return t('finish.shortcutsStartMenu');
    if (createDesktopShortcut) return t('finish.shortcutsDesktop');
    return t('finish.shortcutsNone');
  });

  const effectiveServiceEnabled = $derived(
    scope === 'all_users' && installCaddy && installCaddyService
  );

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }

  function applyScope(nextScope: InstallScope) {
    scope = nextScope;
    installDir =
      nextScope === 'all_users' ? context.allUsersDefaultDir : context.currentUserDefaultDir;
    if (nextScope === 'current_user') {
      installCaddyService = false;
    } else if (installCaddy) {
      installCaddyService = true;
    }
    void verifyPath(installDir);
  }

  async function verifyPath(candidate: string) {
    try {
      await validateInstallPath(candidate, locale);
      pathError = null;
    } catch (err) {
      pathError = String(err);
    }
  }

  $effect(() => {
    const _currentLocale = locale;
    void _currentLocale;
    if (untrack(() => Boolean(pathError))) {
      void verifyPath(untrack(() => installDir));
    }
  });

  async function handleBrowse() {
    try {
      const picked = await pickInstallDirectory(installDir);
      if (picked) {
        const resolved = appendAppFolderIfMissing(picked);
        installDir = resolved;
        await verifyPath(resolved);
      }
    } catch (err) {
      pathError = String(err);
    }
  }

  async function startInstall() {
    if (!context.hasPayload) return;
    await verifyPath(installDir);
    if (pathError) return;

    step = 'progress';
    terminalStatus = 'running';
    progressPercent = 4;
    progressStep = t('loading.context');
    progressLogs = [];
    errorMessage = null;
    finishReady = false;
    if (finishReadyTimer) {
      clearTimeout(finishReadyTimer);
      finishReadyTimer = null;
    }
    finishedInstallDir = installDir;
    onBusyChange(true);

    try {
      await runInstall({
        scope,
        installDir,
        installCaddy,
        installCaddyService: scope === 'all_users' && installCaddy && installCaddyService,
        createStartMenuShortcut,
        createDesktopShortcut,
        language: locale,
      });
    } catch (err) {
      terminalStatus = 'error';
      errorMessage = String(err);
      onBusyChange(false);
    }
  }

  function handleProgressEvent(ev: InstallerProgressEvent) {
    if (ev.phase !== 'install') return;
    progressPercent = ev.percent;
    progressStep = ev.step;
    if (ev.logLine) {
      progressLogs = [...progressLogs, ev.logLine];
    }
    if (ev.installDir) {
      finishedInstallDir = ev.installDir;
    }

    if (ev.status === 'done') {
      terminalStatus = 'done';
      onBusyChange(false);
      finishReady = false;
      step = 'finish';
      if (finishReadyTimer) {
        clearTimeout(finishReadyTimer);
      }
      finishReadyTimer = setTimeout(() => {
        finishReady = true;
        finishReadyTimer = null;
      }, 300);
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

  async function handleFinish() {
    if (!finishReady) return;
    if (launchAfterFinish) {
      try {
        await launchInstalledApp(finishedInstallDir, locale);
        return;
      } catch (err) {
        errorMessage = String(err);
        return;
      }
    }
    await closeInstallerWindow();
  }

  onMount(async () => {
    unlisten = await listenInstallerProgress(handleProgressEvent);
  });

  onDestroy(() => {
    if (finishReadyTimer) {
      clearTimeout(finishReadyTimer);
      finishReadyTimer = null;
    }
    if (unlisten) unlisten();
  });
</script>

<div class="flex min-h-0 flex-1 flex-col">
  <WizardStepper
    steps={stepperItems}
    currentStepId={step}
    allCompleted={step === 'finish'}
    ariaLabel={t('stepper.progress')}
  />

  <div class="flex min-h-0 flex-1 flex-col justify-between px-5 pt-4 pb-5">
    <!-- Main Content -->
    <div
      class="flex min-h-0 flex-1 flex-col gap-3 {step === 'progress'
        ? 'overflow-hidden'
        : 'overflow-y-auto pr-0.5'}"
    >
      {#if step === 'maintenance' && context.existingInstall}
        <InstallMaintenanceStep
          {context}
          {locale}
          {targetVersion}
          bind:downgradeAcknowledged
          onReinstall={() => (step = 'components')}
          onUninstall={onSwitchToUninstall}
        />
      {:else if step === 'welcome'}
        <div class="flex flex-col gap-1.5">
          <h1 class="text-2xl font-semibold tracking-tight text-foreground">
            {t('welcome.title', { version: targetVersion })}
          </h1>
          <p class="text-[13px] leading-relaxed text-secondary-fg">{t('welcome.subtitle')}</p>
        </div>

        {#if !context.hasPayload}
          <div
            class="flex items-start gap-2.5 rounded-lg border border-warning-border bg-warning-bg p-3 text-[13px] text-warning-fg"
          >
            <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
            <span>{t('welcome.noPayloadWarning')}</span>
          </div>
        {/if}

        <div class="grid gap-2">
          <div class="flex items-start gap-3 rounded-lg border border-border-subtle bg-surface p-3">
            <Globe class="mt-0.5 h-4.5 w-4.5 shrink-0 text-accent" />
            <div>
              <div class="text-sm font-semibold text-foreground">{t('welcome.feature1Title')}</div>
              <div class="text-[13px] text-muted-fg">{t('welcome.feature1Desc')}</div>
            </div>
          </div>
          <div class="flex items-start gap-3 rounded-lg border border-border-subtle bg-surface p-3">
            <Layers class="mt-0.5 h-4.5 w-4.5 shrink-0 text-info-fg" />
            <div>
              <div class="text-sm font-semibold text-foreground">{t('welcome.feature2Title')}</div>
              <div class="text-[13px] text-muted-fg">{t('welcome.feature2Desc')}</div>
            </div>
          </div>
          <div class="flex items-start gap-3 rounded-lg border border-border-subtle bg-surface p-3">
            <ShieldCheck class="mt-0.5 h-4.5 w-4.5 shrink-0 text-success-fg" />
            <div>
              <div class="text-sm font-semibold text-foreground">{t('welcome.feature3Title')}</div>
              <div class="text-[13px] text-muted-fg">{t('welcome.feature3Desc')}</div>
            </div>
          </div>
        </div>

        <div
          class="mt-auto grid grid-cols-3 gap-2.5 rounded-lg border border-border-subtle bg-surface/65 px-3.5 py-2.5 text-xs"
        >
          <div class="flex flex-col gap-0.5">
            <span class="text-[11px] text-muted-fg">{t('welcome.metaVersion')}</span>
            <span class="font-mono font-semibold text-foreground">v{targetVersion}</span>
          </div>
          <div class="flex flex-col gap-0.5">
            <span class="text-[11px] text-muted-fg">{t('welcome.metaCaddy')}</span>
            <span class="font-mono font-semibold text-foreground">
              {context.payloadCaddyVersion ? `v${context.payloadCaddyVersion}` : '—'}
            </span>
          </div>
          <div class="flex flex-col gap-0.5">
            <span class="text-[11px] text-muted-fg">{t('welcome.metaPlatform')}</span>
            <span class="font-medium text-foreground">{t('welcome.metaPlatformValue')}</span>
          </div>
        </div>
      {:else if step === 'scope'}
        <InstallScopeStep
          {locale}
          {scope}
          bind:installDir
          {pathError}
          onApplyScope={applyScope}
          onVerifyPath={verifyPath}
          onBrowse={handleBrowse}
        />
      {:else if step === 'components'}
        <InstallComponentsStep
          {locale}
          {scope}
          {installDir}
          payloadCaddyVersion={context.payloadCaddyVersion}
          bind:installCaddy
          bind:installCaddyService
          bind:createStartMenuShortcut
          bind:createDesktopShortcut
        />
      {:else if step === 'progress' || step === 'finish'}
        <InstallProgressStep
          mode={step}
          {locale}
          {targetVersion}
          {terminalStatus}
          {errorMessage}
          {progressPercent}
          {progressStep}
          {progressLogs}
          {finishedInstallDir}
          {scope}
          {installCaddy}
          {effectiveServiceEnabled}
          {shortcutsSummary}
          bind:launchAfterFinish
        />
      {/if}
    </div>

    <!-- Footer Actions -->
    <footer class="mt-3.5 flex items-center justify-between border-t border-border-subtle pt-3.5">
      <div>
        {#if step === 'scope'}
          <button
            type="button"
            onclick={() => (step = 'welcome')}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover hover:text-foreground"
          >
            {t('nav.back')}
          </button>
        {:else if step === 'components'}
          <button
            type="button"
            onclick={() => (step = context.existingInstall ? 'maintenance' : 'scope')}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover hover:text-foreground"
          >
            {t('nav.back')}
          </button>
        {:else if step === 'progress' && (terminalStatus === 'error' || terminalStatus === 'cancelled')}
          <button
            type="button"
            onclick={() => (step = 'components')}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover hover:text-foreground"
          >
            {t('nav.back')}
          </button>
        {/if}
      </div>

      <div class="flex items-center gap-2.5">
        {#if step === 'maintenance'}
          <button
            type="button"
            onclick={() => void closeInstallerWindow()}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover"
          >
            {t('nav.cancel')}
          </button>
        {:else if step === 'welcome'}
          <button
            type="button"
            onclick={() => void closeInstallerWindow()}
            class="rounded-lg border border-border bg-surface px-4 py-2 text-sm font-medium text-secondary-fg hover:bg-surface-hover"
          >
            {t('nav.cancel')}
          </button>
          <button
            type="button"
            disabled={!context.hasPayload}
            onclick={() => (step = 'scope')}
            class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-45"
          >
            {t('nav.next')}
          </button>
        {:else if step === 'scope'}
          <button
            type="button"
            disabled={Boolean(pathError)}
            onclick={() => (step = 'components')}
            class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-45"
          >
            {t('nav.next')}
          </button>
        {:else if step === 'components'}
          <button
            type="button"
            disabled={!context.hasPayload}
            onclick={() => void startInstall()}
            class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-45"
          >
            {t(context.existingInstall ? 'nav.reinstall' : 'nav.install')}
          </button>
        {:else if step === 'progress'}
          {#if terminalStatus === 'error' || terminalStatus === 'cancelled'}
            <button
              type="button"
              onclick={() => void startInstall()}
              class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent-hover"
            >
              {t('nav.retry')}
            </button>
          {/if}
        {:else if step === 'finish'}
          <button
            type="button"
            disabled={!finishReady}
            onclick={() => void handleFinish()}
            class="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-75"
          >
            {t('nav.finish')}
          </button>
        {/if}
      </div>
    </footer>
  </div>
</div>
