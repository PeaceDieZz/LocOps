import type { ThemeSummary } from '../../types/theme';

export const DEFAULT_THEME_ID = 'locops-dark';

/**
 * Resolves a human-readable theme description for the active UI locale.
 * Built-in presets use LocalizationService keys (`settings.theme.desc.<id>`);
 * custom themes optionally provide a `descriptions` map by BCP 47 tag with
 * fallback to the plain `description` field.
 */
export function resolveThemeDescription(
  theme: Pick<ThemeSummary, 'id' | 'is_builtin' | 'description' | 'descriptions'>,
  locale: string,
  translate: (key: string) => string
): string {
  if (theme.is_builtin) {
    const key = `settings.theme.desc.${theme.id}`;
    const localized = translate(key);
    if (localized !== key) {
      return localized;
    }
    return theme.description ?? '';
  }

  if (theme.descriptions && typeof theme.descriptions === 'object') {
    const entries = Object.entries(theme.descriptions);
    const normalizedLocale = locale.trim().toLowerCase();
    const exactMatch = entries.find(([tag]) => tag.trim().toLowerCase() === normalizedLocale);
    if (exactMatch?.[1]) {
      return exactMatch[1];
    }

    const baseLang = normalizedLocale.split('-')[0];
    if (baseLang) {
      const prefixMatch = entries.find(([tag]) => {
        const normTag = tag.trim().toLowerCase();
        return normTag === baseLang || normTag.startsWith(`${baseLang}-`);
      });
      if (prefixMatch?.[1]) {
        return prefixMatch[1];
      }
    }

    const englishFallback = entries.find(([tag]) => {
      const normTag = tag.trim().toLowerCase();
      return normTag === 'en-us' || normTag === 'en';
    });
    if (englishFallback?.[1]) {
      return englishFallback[1];
    }
  }

  return theme.description ?? '';
}

export const BUILTIN_THEME_SUMMARIES: ThemeSummary[] = [
  {
    id: 'locops-dark',
    name: 'LocOps Dark',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Signature LocOps dark palette built on deep midnight indigo surfaces with vibrant magenta-coral accents inspired by the app emblem.',
    is_builtin: true,
    preview: {
      canvas: '#090913',
      surface: '#151528',
      surface_elevated: '#222040',
      accent: '#d6296f',
      text: '#f4f3fa',
      status_success: '#34d399',
      status_warning: '#fbbf24',
      status_danger: '#f87171',
    },
  },
  {
    id: 'locops-graphite',
    name: 'Graphite',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Classic infrastructure operations dark palette with subtle graphite surfaces and crisp borders.',
    is_builtin: true,
    preview: {
      canvas: '#090d13',
      surface: '#161b22',
      surface_elevated: '#21262d',
      accent: '#2f81f7',
      text: '#f0f6fc',
      status_success: '#3fb950',
      status_warning: '#d29922',
      status_danger: '#f85149',
    },
  },
  {
    id: 'github-dark',
    name: 'GitHub Dark',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Classic GitHub dark theme with neutral charcoal surfaces.',
    is_builtin: true,
    preview: {
      canvas: '#010409',
      surface: '#0d1117',
      surface_elevated: '#161b22',
      accent: '#1f6feb',
      text: '#e6edf3',
      status_success: '#2ea043',
      status_warning: '#d29922',
      status_danger: '#f85149',
    },
  },
  {
    id: 'midnight',
    name: 'Midnight OLED',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Pure black OLED power-saving theme with neon blue accents.',
    is_builtin: true,
    preview: {
      canvas: '#000000',
      surface: '#0a0a0a',
      surface_elevated: '#141414',
      accent: '#0070f3',
      text: '#ffffff',
      status_success: '#00e676',
      status_warning: '#ffab00',
      status_danger: '#ff1744',
    },
  },
  {
    id: 'nord',
    name: 'Nord',
    author: 'Arctic Ice Studio / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Arctic, north-bluish clean color palette.',
    is_builtin: true,
    preview: {
      canvas: '#242933',
      surface: '#2e3440',
      surface_elevated: '#3b4252',
      accent: '#88c0d0',
      text: '#eceff4',
      status_success: '#a3be8c',
      status_warning: '#ebcb8b',
      status_danger: '#bf616a',
    },
  },
  {
    id: 'dracula',
    name: 'Dracula',
    author: 'Zeno Rocha / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Iconic dark theme with purple and cyan accents.',
    is_builtin: true,
    preview: {
      canvas: '#1e1f29',
      surface: '#282a36',
      surface_elevated: '#343746',
      accent: '#bd93f9',
      text: '#f8f8f2',
      status_success: '#50fa7b',
      status_warning: '#f1fa8c',
      status_danger: '#ff5555',
    },
  },
  {
    id: 'catppuccin-mocha',
    name: 'Catppuccin Mocha',
    author: 'Catppuccin Org / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Soothing dark pastel theme with warm lavender accents.',
    is_builtin: true,
    preview: {
      canvas: '#11111b',
      surface: '#1e1e2e',
      surface_elevated: '#313244',
      accent: '#cba6f7',
      text: '#cdd6f4',
      status_success: '#a6e3a1',
      status_warning: '#f9e2af',
      status_danger: '#f38ba8',
    },
  },
  {
    id: 'tokyo-night',
    name: 'Tokyo Night',
    author: 'folke / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Downtown Tokyo neon night aesthetic.',
    is_builtin: true,
    preview: {
      canvas: '#16161e',
      surface: '#1a1b26',
      surface_elevated: '#24283b',
      accent: '#7aa2f7',
      text: '#c0caf5',
      status_success: '#9ece6a',
      status_warning: '#e0af68',
      status_danger: '#f7768e',
    },
  },
  {
    id: 'solarized-dark',
    name: 'Solarized Dark',
    author: 'Ethan Schoonover / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Precision-engineered low-contrast teal palette.',
    is_builtin: true,
    preview: {
      canvas: '#00212b',
      surface: '#002b36',
      surface_elevated: '#073642',
      accent: '#268bd2',
      text: '#93a1a1',
      status_success: '#859900',
      status_warning: '#b58900',
      status_danger: '#dc322f',
    },
  },
  {
    id: 'gruvbox-dark',
    name: 'Gruvbox Dark',
    author: 'morhetz / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Retro groove warm earthy dark palette.',
    is_builtin: true,
    preview: {
      canvas: '#1d2021',
      surface: '#282828',
      surface_elevated: '#3c3836',
      accent: '#fe8019',
      text: '#ebdbb2',
      status_success: '#b8bb26',
      status_warning: '#fabd2f',
      status_danger: '#fb4934',
    },
  },
  {
    id: 'one-dark',
    name: 'One Dark Pro',
    author: 'Binaryify / Atom / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Deep modern dark theme with vivid blue highlights.',
    is_builtin: true,
    preview: {
      canvas: '#21252b',
      surface: '#282c34',
      surface_elevated: '#2f343f',
      accent: '#61afef',
      text: '#abb2bf',
      status_success: '#98c379',
      status_warning: '#e5c07b',
      status_danger: '#e06c75',
    },
  },
  {
    id: 'rose-pine',
    name: 'Rosé Pine',
    author: 'Rosé Pine / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description: 'Minimalist warm dark palette with soft rose and pine tones.',
    is_builtin: true,
    preview: {
      canvas: '#14141d',
      surface: '#191724',
      surface_elevated: '#21202e',
      accent: '#eb6f92',
      text: '#e0def4',
      status_success: '#31748f',
      status_warning: '#f6c177',
      status_danger: '#eb6f92',
    },
  },
  {
    id: 'locops-light',
    name: 'LocOps Light',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'light',
    description: 'Crisp high-contrast day-time light theme.',
    is_builtin: true,
    preview: {
      canvas: '#ebf0f4',
      surface: '#ffffff',
      surface_elevated: '#f6f8fa',
      accent: '#0969da',
      text: '#1f2328',
      status_success: '#1a7f37',
      status_warning: '#9a6700',
      status_danger: '#d1242f',
    },
  },
  {
    id: 'high-contrast',
    name: 'High Contrast (WCAG AAA)',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description: 'Maximized contrast dark theme meeting strict accessibility standards.',
    is_builtin: true,
    preview: {
      canvas: '#000000',
      surface: '#050505',
      surface_elevated: '#121212',
      accent: '#58a6ff',
      text: '#ffffff',
      status_success: '#3fb950',
      status_warning: '#d29922',
      status_danger: '#ff7b72',
    },
  },
  {
    id: 'github-light',
    name: 'GitHub Light',
    author: 'GitHub',
    version: '1.0.0',
    mode: 'light',
    description:
      'Clean daytime developer theme with balanced gray surfaces and green/blue semantic markers.',
    is_builtin: true,
    preview: {
      canvas: '#f6f8fa',
      surface: '#ffffff',
      surface_elevated: '#eaeef2',
      accent: '#1f883d',
      text: '#1f2328',
      status_success: '#1a7f37',
      status_warning: '#9a6700',
      status_danger: '#cf222e',
    },
  },
  {
    id: 'catppuccin-latte',
    name: 'Catppuccin Latte',
    author: 'Catppuccin',
    version: '1.0.0',
    mode: 'light',
    description:
      'Soothing pastel light palette with warm cream surfaces and crisp lavender accents.',
    is_builtin: true,
    preview: {
      canvas: '#dce0e8',
      surface: '#e6e9ef',
      surface_elevated: '#ccd0da',
      accent: '#1e66f5',
      text: '#4c4f69',
      status_success: '#40a02b',
      status_warning: '#df8e1d',
      status_danger: '#d20f39',
    },
  },
  {
    id: 'solarized-light',
    name: 'Solarized Light',
    author: 'Ethan Schoonover',
    version: '1.0.0',
    mode: 'light',
    description: 'Warm low-glare sandstone light palette tuned for extended daytime readability.',
    is_builtin: true,
    preview: {
      canvas: '#eee8d5',
      surface: '#faf3de',
      surface_elevated: '#e4ddc8',
      accent: '#268bd2',
      text: '#073642',
      status_success: '#2f7a00',
      status_warning: '#8a6800',
      status_danger: '#c42b28',
    },
  },
  {
    id: 'rose-pine-dawn',
    name: 'Rosé Pine Dawn',
    author: 'Rosé Pine',
    version: '1.0.0',
    mode: 'light',
    description:
      'Gentle dawn light theme combining warm parchment tones with muted rose and pine accents.',
    is_builtin: true,
    preview: {
      canvas: '#f2e9e1',
      surface: '#fffaf3',
      surface_elevated: '#ede4db',
      accent: '#d7827e',
      text: '#575279',
      status_success: '#286983',
      status_warning: '#b56e17',
      status_danger: '#b4637a',
    },
  },
  {
    id: 'quiet-paper',
    name: 'Quiet Paper',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'light',
    description:
      'Neutral warm-stone monochrome light workspace inspired by Linear and Vercel light modes.',
    is_builtin: true,
    preview: {
      canvas: '#f4f4f5',
      surface: '#ffffff',
      surface_elevated: '#ededef',
      accent: '#27272a',
      text: '#18181b',
      status_success: '#15803d',
      status_warning: '#a16207',
      status_danger: '#b91c1c',
    },
  },
  {
    id: 'zinc-neutral',
    name: 'Zinc Neutral',
    author: 'LocOps Team',
    version: '1.0.0',
    mode: 'dark',
    description:
      'Distraction-free neutral charcoal dark palette without cool blue cast, styled after shadcn zinc.',
    is_builtin: true,
    preview: {
      canvas: '#09090b',
      surface: '#18181b',
      surface_elevated: '#27272a',
      accent: '#3b82f6',
      text: '#fafafa',
      status_success: '#4ade80',
      status_warning: '#fbbf24',
      status_danger: '#f87171',
    },
  },
  {
    id: 'kanagawa',
    name: 'Kanagawa',
    author: 'Rebelot / LocOps',
    version: '1.0.0',
    mode: 'dark',
    description:
      "Warm ink-wash dark palette inspired by Katsushika Hokusai's Great Wave and muted amber hues.",
    is_builtin: true,
    preview: {
      canvas: '#16161d',
      surface: '#252530',
      surface_elevated: '#363646',
      accent: '#7e9cd8',
      text: '#dcd7ba',
      status_success: '#98bb6c',
      status_warning: '#e6c384',
      status_danger: '#e82424',
    },
  },
];
