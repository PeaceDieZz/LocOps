import type { DensityMode } from '../../types/tokens';

const DENSITY_STORAGE_KEY = 'locops_density_preference';

export class DensityStore {
  mode = $state<DensityMode>('comfortable');
  private onDensityChange: ((mode: DensityMode) => void) | null = null;
  private transitionTimer: ReturnType<typeof setTimeout> | null = null;

  constructor() {
    this.init();
  }

  setOnDensityChange(cb: ((mode: DensityMode) => void) | null): void {
    this.onDensityChange = cb;
  }

  private init(): void {
    if (typeof window === 'undefined') return;

    try {
      const saved = localStorage.getItem(DENSITY_STORAGE_KEY) as DensityMode | null;
      if (saved === 'comfortable' || saved === 'compact') {
        this.mode = saved;
      }
    } catch {
      // localStorage may be disabled or restricted; keep default
    }

    this.applyToDOM();
  }

  setDensity(mode: DensityMode, persist = true): void {
    if (this.mode === mode) return;
    this.mode = mode;

    if (typeof document !== 'undefined' && persist && document.documentElement?.classList) {
      if (this.transitionTimer) {
        clearTimeout(this.transitionTimer);
        this.transitionTimer = null;
      }
      document.documentElement.classList.add('density-transitioning');
      this.transitionTimer = setTimeout(() => {
        document.documentElement?.classList?.remove('density-transitioning');
        this.transitionTimer = null;
      }, 280);
    }

    if (typeof window !== 'undefined') {
      try {
        localStorage.setItem(DENSITY_STORAGE_KEY, mode);
      } catch {
        // ignore
      }
      this.applyToDOM();
    }

    if (persist) {
      this.onDensityChange?.(mode);
      if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
        void import('@tauri-apps/api/event').then(({ emit }) =>
          emit('locops://density-changed', mode)
        );
      }
    }
  }

  toggle(): void {
    this.setDensity(this.mode === 'comfortable' ? 'compact' : 'comfortable');
  }

  applyToDOM(): void {
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.density = this.mode;
    }
  }
}

export const densityStore = new DensityStore();
