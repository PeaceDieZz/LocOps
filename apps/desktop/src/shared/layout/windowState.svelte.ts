import { isMaximizedWindow } from './window';

class WindowStateStore {
  isMaximized = $state(false);
  private refCount = 0;
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly handleResize = (): void => {
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.resizeTimer = setTimeout(() => {
      void this.refresh();
    }, 150);
  };

  async refresh(): Promise<void> {
    try {
      this.isMaximized = await isMaximizedWindow();
    } catch {
      this.isMaximized = false;
    }
  }

  subscribe(): () => void {
    this.refCount += 1;
    if (this.refCount === 1) {
      void this.refresh();
      if (typeof window !== 'undefined') {
        window.addEventListener('resize', this.handleResize);
      }
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.refCount = Math.max(0, this.refCount - 1);
      if (this.refCount === 0) {
        if (this.resizeTimer) {
          clearTimeout(this.resizeTimer);
          this.resizeTimer = null;
        }
        if (typeof window !== 'undefined') {
          window.removeEventListener('resize', this.handleResize);
        }
      }
    };
  }
}

export const windowState = new WindowStateStore();
