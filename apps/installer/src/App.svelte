<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { getInstallerContext, showInstallerWindow } from './api/installerApi';
  import InstallWizard from './components/InstallWizard.svelte';
  import TitleBar from './components/TitleBar.svelte';
  import UninstallWizard from './components/UninstallWizard.svelte';
  import { formatMessage } from './i18n/messages';
  import type { InstallerContextSnapshot, InstallerLocale } from './types/installer';

  function resolveInitialLocale(): InstallerLocale {
    if (typeof window !== 'undefined') {
      const param = new URLSearchParams(window.location.search).get('lang');
      if (param === 'ru' || param === 'en') {
        return param;
      }
      if ((navigator.language ?? '').toLowerCase().startsWith('ru')) {
        return 'ru';
      }
    }
    return 'en';
  }

  function nextAnimationFrame(): Promise<void> {
    return new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
  }

  let context = $state<InstallerContextSnapshot | null>(null);
  let locale = $state<InstallerLocale>(resolveInitialLocale());
  let busy = $state<boolean>(false);
  let ready = $state<boolean>(false);
  let loadError = $state<string | null>(null);
  let viewMode = $state<'install' | 'uninstall'>('install');

  onMount(async () => {
    try {
      const fontsReady =
        typeof document !== 'undefined' && document.fonts
          ? Promise.race([
              document.fonts.ready,
              new Promise<void>((resolve) => setTimeout(resolve, 350)),
            ])
          : Promise.resolve();

      const [ctx] = await Promise.all([getInstallerContext(), fontsReady]);
      context = ctx;
      locale = ctx.osLanguage === 'ru' ? 'ru' : 'en';
      viewMode = ctx.mode === 'uninstall' ? 'uninstall' : 'install';
    } catch (err) {
      loadError = String(err);
    } finally {
      ready = true;
      await tick();
      await nextAnimationFrame();
      await nextAnimationFrame();
      await showInstallerWindow().catch(() => {});
    }
  });
</script>

<div
  class="flex h-full w-full flex-col overflow-hidden rounded-xl border border-border-subtle bg-background transition-opacity duration-75"
  class:opacity-0={!ready}
>
  <TitleBar
    {locale}
    version={context?.payloadVersion ?? context?.appVersion ?? __APP_VERSION__}
    isUninstall={viewMode === 'uninstall'}
    {busy}
    onToggleLocale={(next) => (locale = next)}
  />

  {#if loadError}
    <div class="flex flex-1 items-center justify-center p-6 text-sm text-danger-fg">
      {loadError}
    </div>
  {:else if !context}
    <div class="flex flex-1 items-center justify-center text-sm text-muted-fg">
      {formatMessage(locale, 'loading.context')}
    </div>
  {:else if viewMode === 'uninstall' && context.uninstallArtifacts}
    <UninstallWizard
      artifacts={context.uninstallArtifacts}
      {locale}
      onBusyChange={(val) => (busy = val)}
      onBackToMaintenance={context.mode === 'install' ? () => (viewMode = 'install') : undefined}
    />
  {:else}
    <InstallWizard
      {context}
      {locale}
      onBusyChange={(val) => (busy = val)}
      onSwitchToUninstall={() => {
        if (context?.uninstallArtifacts) {
          viewMode = 'uninstall';
        }
      }}
    />
  {/if}
</div>
