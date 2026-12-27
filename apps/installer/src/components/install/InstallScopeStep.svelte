<script lang="ts">
  import { FolderOpen, User, Users } from '@lucide/svelte';
  import { formatMessage } from '../../i18n/messages';
  import type { InstallerLocale, InstallScope } from '../../types/installer';

  interface Props {
    locale: InstallerLocale;
    scope: InstallScope;
    installDir?: string;
    pathError: string | null;
    onApplyScope: (scope: InstallScope) => void;
    onVerifyPath: (candidate: string) => void | Promise<void>;
    onBrowse: () => void | Promise<void>;
  }

  let {
    locale,
    scope,
    installDir = $bindable(''),
    pathError,
    onApplyScope,
    onVerifyPath,
    onBrowse,
  }: Props = $props();

  function t(key: Parameters<typeof formatMessage>[1], params?: Record<string, string | number>) {
    return formatMessage(locale, key, params);
  }
</script>

<div class="flex flex-col gap-1">
  <h1 class="text-xl font-semibold text-foreground">{t('scope.title')}</h1>
  <p class="text-[13px] text-muted-fg">{t('scope.subtitle')}</p>
</div>

<div class="grid gap-2.5">
  <button
    type="button"
    onclick={() => onApplyScope('all_users')}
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
    onclick={() => onApplyScope('current_user')}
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
      oninput={() => void onVerifyPath(installDir)}
      class="min-w-0 flex-1 rounded-lg border bg-canvas px-3 py-2 font-mono text-xs text-foreground outline-none transition-colors {pathError
        ? 'border-danger-border'
        : 'border-border focus:border-accent'}"
    />
    <button
      type="button"
      onclick={() => void onBrowse()}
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
