<script lang="ts">
  import Icon from '../ui/Icon.svelte';
  import { cn } from '../ui/utils';

  interface Props {
    flag?: string | null;
    tag?: string;
    size?: 'sm' | 'md';
    class?: string;
  }

  let { flag = null, tag = '', size = 'sm', class: className = '' }: Props = $props();

  const LANGUAGE_DEFAULT_COUNTRY: Record<string, string> = {
    en: 'US',
    ru: 'RU',
    de: 'DE',
    fr: 'FR',
    es: 'ES',
    it: 'IT',
    pt: 'PT',
    pl: 'PL',
    tr: 'TR',
    uk: 'UA',
    be: 'BY',
    kk: 'KZ',
    zh: 'CN',
    ja: 'JP',
    ko: 'KR',
    nl: 'NL',
    sv: 'SE',
    nb: 'NO',
    nn: 'NO',
    no: 'NO',
    fi: 'FI',
    da: 'DK',
    cs: 'CZ',
    he: 'IL',
    ar: 'SA',
    vi: 'VN',
    id: 'ID',
    th: 'TH',
    hi: 'IN',
  };

  function resolveCountryCode(explicitFlag?: string | null, localeTag?: string): string | null {
    const trimmed = explicitFlag?.trim();
    if (trimmed && /^[A-Za-z]{2}$/.test(trimmed)) {
      return trimmed.toUpperCase();
    }
    if (!localeTag) return null;
    const parts = localeTag.split('-');
    for (let i = 1; i < parts.length; i++) {
      const sub = parts[i];
      if (sub && /^[A-Za-z]{2}$/.test(sub)) {
        return sub.toUpperCase();
      }
    }
    const primary = parts[0]?.toLowerCase();
    if (primary && primary in LANGUAGE_DEFAULT_COUNTRY) {
      return LANGUAGE_DEFAULT_COUNTRY[primary] ?? null;
    }
    return null;
  }

  const code = $derived(resolveCountryCode(flag, tag));
  const dims = $derived(size === 'md' ? 'w-5 h-3.5' : 'w-4 h-3');
</script>

{#if code}
  <span
    aria-hidden="true"
    class={cn(
      'inline-flex shrink-0 items-center justify-center overflow-hidden rounded-[2px] border border-border-subtle/80 bg-surface',
      dims,
      className
    )}
  >
    {#if code === 'RU'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#ffffff" />
        <rect width="20" height="4.67" y="4.67" fill="#0039a6" />
        <rect width="20" height="4.67" y="9.33" fill="#d52b1e" />
      </svg>
    {:else if code === 'US'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#b22234" />
        <rect width="20" height="2" y="2" fill="#ffffff" />
        <rect width="20" height="2" y="6" fill="#ffffff" />
        <rect width="20" height="2" y="10" fill="#ffffff" />
        <rect width="9" height="8" y="0" fill="#3c3b6e" />
        <circle cx="2.5" cy="2" r="0.6" fill="#ffffff" />
        <circle cx="4.5" cy="2" r="0.6" fill="#ffffff" />
        <circle cx="6.5" cy="2" r="0.6" fill="#ffffff" />
        <circle cx="3.5" cy="4" r="0.6" fill="#ffffff" />
        <circle cx="5.5" cy="4" r="0.6" fill="#ffffff" />
        <circle cx="2.5" cy="6" r="0.6" fill="#ffffff" />
        <circle cx="4.5" cy="6" r="0.6" fill="#ffffff" />
        <circle cx="6.5" cy="6" r="0.6" fill="#ffffff" />
      </svg>
    {:else if code === 'GB'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#012169" />
        <path d="M0 0 L20 14 M20 0 L0 14" stroke="#ffffff" stroke-width="2.6" />
        <path d="M0 0 L20 14 M20 0 L0 14" stroke="#c8102e" stroke-width="1.3" />
        <path d="M10 0 V14 M0 7 H20" stroke="#ffffff" stroke-width="4" />
        <path d="M10 0 V14 M0 7 H20" stroke="#c8102e" stroke-width="2.2" />
      </svg>
    {:else if code === 'DE'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#18181b" />
        <rect width="20" height="4.67" y="4.67" fill="#dd0000" />
        <rect width="20" height="4.67" y="9.33" fill="#ffce00" />
      </svg>
    {:else if code === 'FR'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="6.67" height="14" x="0" fill="#0055a4" />
        <rect width="6.67" height="14" x="6.67" fill="#ffffff" />
        <rect width="6.67" height="14" x="13.33" fill="#ef4135" />
      </svg>
    {:else if code === 'IT'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="6.67" height="14" x="0" fill="#009246" />
        <rect width="6.67" height="14" x="6.67" fill="#ffffff" />
        <rect width="6.67" height="14" x="13.33" fill="#ce2b37" />
      </svg>
    {:else if code === 'ES'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="3.5" y="0" fill="#aa151b" />
        <rect width="20" height="7" y="3.5" fill="#f1bf00" />
        <rect width="20" height="3.5" y="10.5" fill="#aa151b" />
      </svg>
    {:else if code === 'PT'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="8" height="14" x="0" fill="#006600" />
        <rect width="12" height="14" x="8" fill="#ff0000" />
        <circle cx="8" cy="7" r="2.2" fill="#ffcc00" />
      </svg>
    {:else if code === 'BR'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#009c3b" />
        <polygon points="10,2 18,7 10,12 2,7" fill="#ffdf00" />
        <circle cx="10" cy="7" r="2.6" fill="#002776" />
      </svg>
    {:else if code === 'UA'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="7" y="0" fill="#0057b7" />
        <rect width="20" height="7" y="7" fill="#ffd700" />
      </svg>
    {:else if code === 'BY'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="9.33" y="0" fill="#d22730" />
        <rect width="20" height="4.67" y="9.33" fill="#009739" />
        <rect width="2.5" height="14" x="0" fill="#ffffff" />
      </svg>
    {:else if code === 'KZ'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#00afca" />
        <circle cx="10" cy="7" r="2.5" fill="#fec50c" />
      </svg>
    {:else if code === 'PL'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="7" y="0" fill="#ffffff" />
        <rect width="20" height="7" y="7" fill="#dc143c" />
      </svg>
    {:else if code === 'NL'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#ae1c28" />
        <rect width="20" height="4.67" y="4.67" fill="#ffffff" />
        <rect width="20" height="4.67" y="9.33" fill="#21468b" />
      </svg>
    {:else if code === 'BE'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="6.67" height="14" x="0" fill="#18181b" />
        <rect width="6.67" height="14" x="6.67" fill="#fae042" />
        <rect width="6.67" height="14" x="13.33" fill="#ed2939" />
      </svg>
    {:else if code === 'AT'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#ed2939" />
        <rect width="20" height="4.67" y="4.67" fill="#ffffff" />
        <rect width="20" height="4.67" y="9.33" fill="#ed2939" />
      </svg>
    {:else if code === 'CH'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#d52b1e" />
        <rect x="8.5" y="3" width="3" height="8" fill="#ffffff" />
        <rect x="6" y="5.5" width="8" height="3" fill="#ffffff" />
      </svg>
    {:else if code === 'CZ'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="7" y="0" fill="#ffffff" />
        <rect width="20" height="7" y="7" fill="#d7141a" />
        <polygon points="0,0 10,7 0,14" fill="#11457e" />
      </svg>
    {:else if code === 'SE'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#006aa7" />
        <rect x="6" y="0" width="2.8" height="14" fill="#fecc02" />
        <rect x="0" y="5.6" width="20" height="2.8" fill="#fecc02" />
      </svg>
    {:else if code === 'FI'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#ffffff" />
        <rect x="6" y="0" width="3" height="14" fill="#003580" />
        <rect x="0" y="5.5" width="20" height="3" fill="#003580" />
      </svg>
    {:else if code === 'DK'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#c60c30" />
        <rect x="6" y="0" width="2.5" height="14" fill="#ffffff" />
        <rect x="0" y="5.75" width="20" height="2.5" fill="#ffffff" />
      </svg>
    {:else if code === 'NO'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#ba0c2f" />
        <rect x="5.5" y="0" width="3.5" height="14" fill="#ffffff" />
        <rect x="0" y="5.25" width="20" height="3.5" fill="#ffffff" />
        <rect x="6.5" y="0" width="1.6" height="14" fill="#00205b" />
        <rect x="0" y="6.2" width="20" height="1.6" fill="#00205b" />
      </svg>
    {:else if code === 'TR'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#e30a17" />
        <circle cx="8" cy="7" r="3.2" fill="#ffffff" />
        <circle cx="9" cy="7" r="2.5" fill="#e30a17" />
        <circle cx="11.8" cy="7" r="1" fill="#ffffff" />
      </svg>
    {:else if code === 'CN'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#de2910" />
        <circle cx="4.2" cy="4" r="1.7" fill="#ffde00" />
        <circle cx="7.2" cy="2" r="0.6" fill="#ffde00" />
        <circle cx="8.2" cy="3.6" r="0.6" fill="#ffde00" />
        <circle cx="8" cy="5.5" r="0.6" fill="#ffde00" />
        <circle cx="6.8" cy="6.8" r="0.6" fill="#ffde00" />
      </svg>
    {:else if code === 'TW'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#fe0000" />
        <rect width="10" height="7" fill="#000095" />
        <circle cx="5" cy="3.5" r="1.8" fill="#ffffff" />
      </svg>
    {:else if code === 'JP'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#ffffff" />
        <circle cx="10" cy="7" r="3.6" fill="#bc002d" />
      </svg>
    {:else if code === 'KR'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#ffffff" />
        <circle cx="10" cy="7" r="3.4" fill="#cd2e3a" />
        <path d="M6.6 7 A3.4 3.4 0 0 0 13.4 7 Z" fill="#0047a0" />
      </svg>
    {:else if code === 'IN'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#ff9933" />
        <rect width="20" height="4.67" y="4.67" fill="#ffffff" />
        <rect width="20" height="4.67" y="9.33" fill="#138808" />
        <circle cx="10" cy="7" r="1.6" fill="#000080" />
      </svg>
    {:else if code === 'IL'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#ffffff" />
        <rect width="20" height="2" y="1.5" fill="#0038b8" />
        <rect width="20" height="2" y="10.5" fill="#0038b8" />
        <polygon points="10,4 12.6,8.5 7.4,8.5" fill="none" stroke="#0038b8" stroke-width="0.9" />
        <polygon points="10,10 12.6,5.5 7.4,5.5" fill="none" stroke="#0038b8" stroke-width="0.9" />
      </svg>
    {:else if code === 'SA'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#006c35" />
        <rect x="4" y="9" width="12" height="1.2" rx="0.6" fill="#ffffff" />
        <rect x="5" y="5" width="10" height="2" rx="0.6" fill="#ffffff" />
      </svg>
    {:else if code === 'VN'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#da251d" />
        <circle cx="10" cy="7" r="2.6" fill="#ffff00" />
      </svg>
    {:else if code === 'ID'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="7" y="0" fill="#ff0000" />
        <rect width="20" height="7" y="7" fill="#ffffff" />
      </svg>
    {:else if code === 'TH'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="2.3" y="0" fill="#a51931" />
        <rect width="20" height="2.3" y="2.3" fill="#ffffff" />
        <rect width="20" height="4.8" y="4.6" fill="#2d2a4a" />
        <rect width="20" height="2.3" y="9.4" fill="#ffffff" />
        <rect width="20" height="2.3" y="11.7" fill="#a51931" />
      </svg>
    {:else if code === 'CA'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="5" height="14" x="0" fill="#d80621" />
        <rect width="10" height="14" x="5" fill="#ffffff" />
        <rect width="5" height="14" x="15" fill="#d80621" />
        <circle cx="10" cy="7" r="2.4" fill="#d80621" />
      </svg>
    {:else if code === 'AU'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="14" fill="#00008b" />
        <rect width="9" height="7" fill="#012169" />
        <path d="M4.5 0 V7 M0 3.5 H9" stroke="#ffffff" stroke-width="1.8" />
        <path d="M4.5 0 V7 M0 3.5 H9" stroke="#c8102e" stroke-width="1" />
        <circle cx="15" cy="4.5" r="0.9" fill="#ffffff" />
        <circle cx="14" cy="9.5" r="1.2" fill="#ffffff" />
        <circle cx="17" cy="7.5" r="0.8" fill="#ffffff" />
      </svg>
    {:else if code === 'MX'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="6.67" height="14" x="0" fill="#006847" />
        <rect width="6.67" height="14" x="6.67" fill="#ffffff" />
        <rect width="6.67" height="14" x="13.33" fill="#ce1126" />
        <circle cx="10" cy="7" r="1.6" fill="#7c5326" />
      </svg>
    {:else if code === 'AR'}
      <svg viewBox="0 0 20 14" class="h-full w-full">
        <rect width="20" height="4.67" y="0" fill="#74acdf" />
        <rect width="20" height="4.67" y="4.67" fill="#ffffff" />
        <rect width="20" height="4.67" y="9.33" fill="#74acdf" />
        <circle cx="10" cy="7" r="1.5" fill="#f6b40e" />
      </svg>
    {:else}
      <span class="font-mono text-[8px] font-bold leading-none tracking-tighter text-secondary-fg">
        {code}
      </span>
    {/if}
  </span>
{:else}
  <Icon name="globe" size={size === 'md' ? 14 : 12} class={cn('text-muted-fg', className)} />
{/if}
