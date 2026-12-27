<script lang="ts">
  import { Minus, X } from '@lucide/svelte';
  import logoUrl from '../assets/locops-logo.png';
  import { closeInstallerWindow, minimizeInstallerWindow } from '../api/installerApi';
  import { formatMessage } from '../i18n/messages';
  import type { InstallerLocale } from '../types/installer';

  interface Props {
    locale: InstallerLocale;
    version: string;
    isUninstall: boolean;
    busy: boolean;
    onToggleLocale: (next: InstallerLocale) => void;
  }

  let { locale, version, isUninstall, busy, onToggleLocale }: Props = $props();
</script>

<header
  data-tauri-drag-region
  class="flex h-12 shrink-0 items-center justify-between border-b border-border-subtle bg-canvas/95 px-4"
>
  <div class="flex items-center gap-2.5" data-tauri-drag-region>
    <img src={logoUrl} alt="LocOps" class="h-6 w-6 rounded-md object-contain" />
    <span class="text-sm font-semibold tracking-tight text-foreground">
      {formatMessage(locale, isUninstall ? 'title.uninstall' : 'title.setup')}
    </span>
    <span
      class="rounded-full border border-border-subtle bg-surface px-2.5 py-0.5 font-mono text-xs text-muted-fg"
    >
      v{version}
    </span>
  </div>

  <div class="flex items-center gap-1.5" data-tauri-drag-region="false">
    <div
      class="mr-1 inline-flex rounded-md border border-border-subtle bg-surface p-0.5 text-xs font-medium"
      role="group"
      aria-label={formatMessage(locale, 'titlebar.language')}
    >
      <button
        type="button"
        disabled={busy}
        onclick={() => onToggleLocale('en')}
        class="rounded px-2.5 py-0.5 transition-colors {locale === 'en'
          ? 'bg-accent text-accent-fg'
          : 'text-muted-fg hover:text-foreground'}"
      >
        EN
      </button>
      <button
        type="button"
        disabled={busy}
        onclick={() => onToggleLocale('ru')}
        class="rounded px-2.5 py-0.5 transition-colors {locale === 'ru'
          ? 'bg-accent text-accent-fg'
          : 'text-muted-fg hover:text-foreground'}"
      >
        RU
      </button>
    </div>

    <button
      type="button"
      aria-label={formatMessage(locale, 'titlebar.minimize')}
      onclick={() => void minimizeInstallerWindow()}
      class="flex h-7 w-7 items-center justify-center rounded-md text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground"
    >
      <Minus class="h-3.5 w-3.5" />
    </button>
    <button
      type="button"
      aria-label={formatMessage(locale, 'titlebar.close')}
      disabled={busy}
      onclick={() => void closeInstallerWindow()}
      class="flex h-7 w-7 items-center justify-center rounded-md text-muted-fg transition-colors hover:bg-danger-bg hover:text-danger-fg disabled:opacity-40"
    >
      <X class="h-3.5 w-3.5" />
    </button>
  </div>
</header>
