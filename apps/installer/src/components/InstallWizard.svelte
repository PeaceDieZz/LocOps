<script lang="ts">
  import {
    AlertTriangle,
    CheckCircle2,
    FolderOpen,
    Globe,
    Layers,
    Play,
    RefreshCw,
    ShieldCheck,
    Trash2,
    User,
    Users,
  } from '@lucide/svelte';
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
    canConfirmMaintenanceReinstall,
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
  let logContainerEl = $state<HTMLDivElement | null>(null);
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

  $effect(() => {
    const _logCount = progressLogs.length;
    void _logCount;
    if (step === 'progress' && logContainerEl) {
      logContainerEl.scrollTop = logContainerEl.scrollHeight;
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
        <div class="flex flex-col gap-1">
          <div class="flex items-center gap-2">
            <span
              class="rounded-full border border-info-border bg-info-bg px-2.5 py-0.5 text-xs font-medium text-info-fg"
            >
              {#if context.versionRelation === 'upgrade'}
                {t('maintenance.upgradeBadge', { version: targetVersion })}
              {:else if context.versionRelation === 'downgrade'}
                {t('maintenance.downgradeBadge', {
                  installed: context.existingInstall.version ?? '?',
                })}
              {:else if context.versionRelation === 'same'}
                {t('maintenance.sameBadge', { version: targetVersion })}
              {:else}
                {t('maintenance.existingBadge')}
              {/if}
            </span>
          </div>
          <h1 class="text-xl font-semibold text-foreground">{t('maintenance.title')}</h1>
          <p class="text-[13px] text-muted-fg">
            {t('maintenance.subtitle', {
              installed: context.existingInstall.version
                ? `v${context.existingInstall.version}`
                : '',
              scope: t(
                context.existingInstall.scope === 'all_users'
                  ? 'maintenance.scopeAllUsers'
                  : 'maintenance.scopeCurrentUser'
              ),
            })}
          </p>
        </div>

        <div class="rounded-xl border border-border-subtle bg-surface/75 px-3.5 py-2.5 text-xs">
          <div class="mb-2 text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
            {t('maintenance.summaryHeading')}
          </div>
          <div class="grid grid-cols-2 gap-x-4 gap-y-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-muted-fg">{t('maintenance.summaryVersion')}:</span>
              <span class="font-mono font-medium text-foreground">
                {context.existingInstall.version ? `v${context.existingInstall.version}` : '—'}
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <span class="text-muted-fg">{t('maintenance.summaryScope')}:</span>
              <span class="font-medium text-foreground">
                {t(
                  context.existingInstall.scope === 'all_users'
                    ? 'maintenance.scopeAllUsers'
                    : 'maintenance.scopeCurrentUser'
                )}
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <span class="text-muted-fg">{t('maintenance.summaryCaddy')}:</span>
              <span
                class={context.existingInstall.bundledCaddy
                  ? 'font-medium text-success-fg'
                  : 'text-muted-fg'}
              >
                {t(
                  context.existingInstall.bundledCaddy
                    ? 'maintenance.statusInstalled'
                    : 'maintenance.statusNotInstalled'
                )}
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <span class="text-muted-fg">{t('maintenance.summaryService')}:</span>
              <span
                class={context.existingInstall.caddyServiceInstalled
                  ? 'font-medium text-success-fg'
                  : 'text-muted-fg'}
              >
                {t(
                  context.existingInstall.caddyServiceInstalled
                    ? 'maintenance.statusInstalled'
                    : 'maintenance.statusNotInstalled'
                )}
              </span>
            </div>
            <div class="col-span-2 flex items-center gap-2 border-t border-border-subtle/70 pt-1.5">
              <span class="shrink-0 text-muted-fg">{t('maintenance.summaryPath')}:</span>
              <span
                class="truncate font-mono text-secondary-fg select-text"
                title={context.existingInstall.installDir}
              >
                {context.existingInstall.installDir}
              </span>
            </div>
          </div>
        </div>

        {#if context.versionRelation === 'downgrade'}
          <div
            class="flex flex-col gap-2 rounded-lg border border-warning-border bg-warning-bg p-3 text-[13px] text-warning-fg"
          >
            <div class="flex items-start gap-2">
              <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                {t('maintenance.downgradeWarn', {
                  version: targetVersion,
                  installed: context.existingInstall.version ?? '?',
                })}
              </span>
            </div>
            <label class="flex cursor-pointer items-center gap-2 text-foreground">
              <input
                type="checkbox"
                bind:checked={downgradeAcknowledged}
                class="h-4 w-4 accent-accent"
              />
              <span>{t('maintenance.downgradeAllowCheck')}</span>
            </label>
          </div>
        {/if}

        <div class="grid gap-2.5">
          <button
            type="button"
            disabled={!context.hasPayload ||
              !canConfirmMaintenanceReinstall(context, downgradeAcknowledged)}
            onclick={() => (step = 'components')}
            class="flex items-start gap-3.5 rounded-xl border border-border bg-surface p-3.5 text-left transition-all hover:border-accent hover:bg-surface-hover disabled:opacity-45"
          >
            <div
              class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-subtle text-accent"
            >
              <RefreshCw class="h-4.5 w-4.5" />
            </div>
            <div class="flex flex-col gap-0.5">
              <span class="text-sm font-semibold text-foreground">
                {t('maintenance.optionReinstallTitle', { version: targetVersion })}
              </span>
              <span class="text-[13px] text-muted-fg">{t('maintenance.optionReinstallDesc')}</span>
            </div>
          </button>

          <button
            type="button"
            onclick={onSwitchToUninstall}
            class="flex items-start gap-3.5 rounded-xl border border-border bg-surface p-3.5 text-left transition-all hover:border-danger-border hover:bg-surface-hover"
          >
            <div
              class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-danger-bg text-danger-fg"
            >
              <Trash2 class="h-4.5 w-4.5" />
            </div>
            <div class="flex flex-col gap-0.5">
              <span class="text-sm font-semibold text-foreground">
                {t('maintenance.optionUninstallTitle')}
              </span>
              <span class="text-[13px] text-muted-fg">{t('maintenance.optionUninstallDesc')}</span>
            </div>
          </button>
        </div>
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
        <div class="flex flex-col gap-1">
          <h1 class="text-xl font-semibold text-foreground">{t('scope.title')}</h1>
          <p class="text-[13px] text-muted-fg">{t('scope.subtitle')}</p>
        </div>

        <div class="grid gap-2.5">
          <button
            type="button"
            onclick={() => applyScope('all_users')}
            class="flex items-start gap-3 rounded-xl border p-3.5 text-left transition-all {scope ===
            'all_users'
              ? 'border-accent bg-elevated'
              : 'border-border bg-surface hover:bg-surface-hover'}"
          >
            <Users class="mt-0.5 h-5 w-5 shrink-0 text-info-fg" />
            <div class="flex-1">
              <div class="flex items-center gap-2">
                <span class="text-sm font-semibold text-foreground">
                  {t('scope.allUsersTitle')}
                </span>
                <span
                  class="rounded border border-warning-border bg-warning-bg px-2 py-0.5 text-xs font-medium text-warning-fg"
                >
                  {t('scope.uacBadge')}
                </span>
              </div>
              <div class="mt-0.5 text-[13px] text-muted-fg">{t('scope.allUsersDesc')}</div>
            </div>
          </button>

          <button
            type="button"
            onclick={() => applyScope('current_user')}
            class="flex items-start gap-3 rounded-xl border p-3.5 text-left transition-all {scope ===
            'current_user'
              ? 'border-accent bg-elevated'
              : 'border-border bg-surface hover:bg-surface-hover'}"
          >
            <User class="mt-0.5 h-5 w-5 shrink-0 text-accent" />
            <div class="flex-1">
              <div class="text-sm font-semibold text-foreground">{t('scope.currentUserTitle')}</div>
              <div class="mt-0.5 text-[13px] text-muted-fg">{t('scope.currentUserDesc')}</div>
            </div>
          </button>
        </div>

        <div class="mt-auto flex flex-col gap-1.5 pt-1">
          <label class="text-sm font-medium text-secondary-fg" for="install-dir-input">
            {t('scope.folderLabel')}
          </label>
          <div class="flex gap-2">
            <input
              id="install-dir-input"
              type="text"
              bind:value={installDir}
              oninput={() => void verifyPath(installDir)}
              class="min-w-0 flex-1 rounded-lg border bg-canvas px-3 py-2 font-mono text-xs text-foreground outline-none transition-colors {pathError
                ? 'border-danger-border'
                : 'border-border focus:border-accent'}"
            />
            <button
              type="button"
              onclick={() => void handleBrowse()}
              class="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3.5 py-2 text-sm font-medium text-foreground transition-colors hover:bg-surface-hover"
            >
              <FolderOpen class="h-4 w-4" />
              <span>{t('scope.browseBtn')}</span>
            </button>
          </div>
          {#if pathError}
            <span class="text-xs text-danger-fg">{pathError}</span>
          {:else}
            <span class="text-xs text-muted-fg">{t('scope.dataNote')}</span>
          {/if}
        </div>
      {:else if step === 'components'}
        <div class="flex flex-col gap-1">
          <h1 class="text-xl font-semibold text-foreground">{t('components.title')}</h1>
          <p class="text-[13px] text-muted-fg">{t('components.subtitle')}</p>
        </div>

        <div class="grid gap-2">
          <div
            class="flex items-start gap-3 rounded-lg border border-border-subtle bg-surface/80 p-3"
          >
            <input type="checkbox" checked disabled class="mt-1 h-4 w-4 accent-accent" />
            <div class="flex-1">
              <div class="flex items-center gap-2">
                <span class="text-sm font-semibold text-foreground">
                  {t('components.coreTitle')}
                </span>
                <span
                  class="rounded border border-border bg-elevated px-2 py-0.5 text-xs text-secondary-fg"
                >
                  {t('components.requiredBadge')}
                </span>
              </div>
              <div class="text-[13px] text-muted-fg">{t('components.coreDesc')}</div>
            </div>
          </div>

          <label
            class="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface p-3 transition-colors hover:bg-surface-hover"
          >
            <input
              type="checkbox"
              bind:checked={installCaddy}
              onchange={() => {
                if (!installCaddy) installCaddyService = false;
              }}
              class="mt-1 h-4 w-4 accent-accent"
            />
            <div class="flex-1">
              <div class="text-sm font-semibold text-foreground">
                {context.payloadCaddyVersion
                  ? t('components.caddyTitle', { version: context.payloadCaddyVersion })
                  : t('components.caddyTitleGeneric')}
              </div>
              <div class="text-[13px] text-muted-fg">{t('components.caddyDesc')}</div>
            </div>
          </label>

          <label
            class="flex items-start gap-3 rounded-lg border p-3 transition-colors {scope ===
              'all_users' && installCaddy
              ? 'cursor-pointer border-border bg-surface hover:bg-surface-hover'
              : 'cursor-not-allowed border-border-subtle bg-surface/40 opacity-55'}"
          >
            <input
              type="checkbox"
              disabled={scope !== 'all_users' || !installCaddy}
              bind:checked={installCaddyService}
              class="mt-1 h-4 w-4 accent-accent"
            />
            <div class="flex-1">
              <div class="text-sm font-semibold text-foreground">
                {t('components.serviceTitle')}
              </div>
              <div class="text-[13px] text-muted-fg">
                {scope === 'all_users' && installCaddy
                  ? t('components.serviceDesc')
                  : t('components.serviceDisabledHint')}
              </div>
            </div>
          </label>

          <div class="flex flex-wrap gap-5 px-1 pt-0.5 text-[13px] text-secondary-fg">
            <label class="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                bind:checked={createStartMenuShortcut}
                class="h-4 w-4 accent-accent"
              />
              <span>{t('components.startMenu')}</span>
            </label>
            <label class="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                bind:checked={createDesktopShortcut}
                class="h-4 w-4 accent-accent"
              />
              <span>{t('components.desktopShortcut')}</span>
            </label>
          </div>
        </div>

        <div
          class="mt-auto flex items-center justify-between gap-4 rounded-lg border border-border-subtle bg-surface/65 px-3.5 py-2 text-xs"
        >
          <div class="flex min-w-0 items-center gap-2">
            <span class="shrink-0 text-muted-fg">{t('components.summaryHeading')}:</span>
            <span class="truncate font-mono text-secondary-fg" title={installDir}>
              {installDir}
            </span>
          </div>
          <span
            class="shrink-0 rounded border border-border bg-elevated px-2 py-0.5 text-secondary-fg"
          >
            {t(
              scope === 'all_users' ? 'maintenance.scopeAllUsers' : 'maintenance.scopeCurrentUser'
            )}
          </span>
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
      {:else if step === 'finish'}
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
                    scope === 'all_users'
                      ? 'maintenance.scopeAllUsers'
                      : 'maintenance.scopeCurrentUser'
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
                <span
                  class={effectiveServiceEnabled ? 'font-medium text-success-fg' : 'text-muted-fg'}
                >
                  {t(
                    effectiveServiceEnabled ? 'finish.valueRegistered' : 'finish.valueNotRegistered'
                  )}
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
