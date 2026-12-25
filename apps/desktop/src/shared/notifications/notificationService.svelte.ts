/**
 * Dual-layer Notification and Tray management service.
 * Manages reactive floating in-app toasts (with pause-on-hover timers)
 * and native OS desktop notifications via `@tauri-apps/plugin-notification`.
 */

import {
  DEFAULT_NOTIFICATION_SETTINGS,
  type NotificationItem,
  type NotificationSettings,
  type NotificationType,
} from '../../types/notifications';
import type { AppSettings } from '../../types/settings';
import { isTauriEnvironment } from '../layout/window';

const SETTINGS_STORAGE_KEY = 'locops_notification_settings';
const MAX_VISIBLE_TOASTS = 5;

const DEFAULT_DURATIONS_MS: Record<NotificationType, number> = {
  info: 4500,
  success: 4500,
  warning: 6000,
  error: 7500,
};

interface ToastTimerEntry {
  timerId: ReturnType<typeof setTimeout> | null;
  startedAt: number;
  remainingMs: number;
}

class NotificationService {
  toasts = $state<NotificationItem[]>([]);
  settings = $state<NotificationSettings>({ ...DEFAULT_NOTIFICATION_SETTINGS });
  private nextId = 0;
  private initPromise: Promise<void> | null = null;
  private onSettingsChange: ((settings: NotificationSettings) => void) | null = null;
  private toastTimers = new Map<string, ToastTimerEntry>();

  constructor() {
    void this.init();
  }

  setOnSettingsChange(cb: ((settings: NotificationSettings) => void) | null): void {
    this.onSettingsChange = cb;
  }

  hydrateFromAppSettings(appSettings: AppSettings, syncTrayBackend = true): void {
    this.settings = {
      minimize_to_tray: appSettings.minimizeToTray,
      enable_desktop_notifications: appSettings.notifications.desktopAlerts,
      notify_gateway_status: appSettings.notifications.gatewayEvents,
      notify_project_events: appSettings.notifications.projectEvents ?? true,
    };

    if (!isTauriEnvironment() && typeof window !== 'undefined') {
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(this.settings));
      } catch {
        // ignore
      }
    }

    if (syncTrayBackend && isTauriEnvironment()) {
      void import('@tauri-apps/api/core')
        .then(({ invoke }) =>
          invoke('tray_set_minimize_to_tray', {
            enabled: this.settings.minimize_to_tray,
          })
        )
        .catch((err) => {
          console.warn('Failed to sync hydrated tray state:', err);
        });
    }
  }

  init(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.performInit();
    }
    return this.initPromise;
  }

  private async performInit(): Promise<void> {
    if (typeof window === 'undefined' || isTauriEnvironment()) return;

    try {
      const stored = localStorage.getItem(SETTINGS_STORAGE_KEY);
      if (stored) {
        const parsed = JSON.parse(stored);
        this.settings = { ...DEFAULT_NOTIFICATION_SETTINGS, ...parsed };
      }
    } catch {
      this.settings = { ...DEFAULT_NOTIFICATION_SETTINGS };
    }
  }

  syncMinimizeToTrayFromEvent(enabled: boolean): void {
    if (this.settings.minimize_to_tray === enabled) return;
    this.settings = { ...this.settings, minimize_to_tray: enabled };
    if (!isTauriEnvironment() && typeof window !== 'undefined') {
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(this.settings));
      } catch {
        // ignore
      }
    }
    this.onSettingsChange?.(this.settings);
  }

  async updateSettings(partial: Partial<NotificationSettings>): Promise<void> {
    this.settings = { ...this.settings, ...partial };

    if (!isTauriEnvironment() && typeof window !== 'undefined') {
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(this.settings));
      } catch (err) {
        console.warn('Failed to persist notification settings:', err);
      }
    }

    if (partial.minimize_to_tray !== undefined && isTauriEnvironment()) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke('tray_set_minimize_to_tray', {
          enabled: this.settings.minimize_to_tray,
        });
      } catch (err) {
        console.warn('Failed to sync minimize_to_tray with backend:', err);
      }
    }

    this.onSettingsChange?.(this.settings);
  }

  private scheduleTimer(id: string, durationMs: number): void {
    this.clearTimer(id);
    if (durationMs <= 0 || typeof setTimeout === 'undefined') return;

    const timerId = setTimeout(() => {
      this.dismissToast(id);
    }, durationMs);

    this.toastTimers.set(id, {
      timerId,
      startedAt: Date.now(),
      remainingMs: durationMs,
    });
  }

  private clearTimer(id: string): void {
    const entry = this.toastTimers.get(id);
    if (entry?.timerId) {
      clearTimeout(entry.timerId);
    }
    this.toastTimers.delete(id);
  }

  private isAppInBackground(): boolean {
    if (typeof document === 'undefined') return false;
    if (document.hidden) return true;
    return typeof document.hasFocus === 'function' ? !document.hasFocus() : false;
  }

  showToast(options: {
    type?: NotificationType;
    title: string;
    message?: string;
    durationMs?: number;
    sendDesktop?: boolean;
    forceDesktop?: boolean;
  }): string {
    const id = `toast-${Date.now()}-${++this.nextId}`;
    const type = options.type ?? 'info';
    const durationMs = options.durationMs ?? DEFAULT_DURATIONS_MS[type];

    const toast: NotificationItem = {
      id,
      type,
      title: options.title,
      message: options.message,
      timestamp: Date.now(),
      durationMs,
      paused: false,
    };

    const next = [...this.toasts, toast];
    while (next.length > MAX_VISIBLE_TOASTS) {
      const evicted = next.shift();
      if (evicted) {
        this.clearTimer(evicted.id);
      }
    }
    this.toasts = next;

    if (durationMs > 0) {
      this.scheduleTimer(id, durationMs);
    }

    if (options.sendDesktop && (options.forceDesktop || this.isAppInBackground())) {
      void this.sendDesktopNotification(
        options.title,
        options.message,
        Boolean(options.forceDesktop)
      );
    }

    return id;
  }

  pauseToast(id: string): void {
    const entry = this.toastTimers.get(id);
    if (!entry) return;

    if (entry.timerId) {
      clearTimeout(entry.timerId);
      entry.timerId = null;
      const elapsed = Math.max(0, Date.now() - entry.startedAt);
      entry.remainingMs = Math.max(250, entry.remainingMs - elapsed);
    }

    this.toasts = this.toasts.map((item) => (item.id === id ? { ...item, paused: true } : item));
  }

  resumeToast(id: string): void {
    const entry = this.toastTimers.get(id);
    if (!entry || entry.timerId !== null) return;

    this.toasts = this.toasts.map((item) => (item.id === id ? { ...item, paused: false } : item));
    this.scheduleTimer(id, entry.remainingMs);
  }

  info(title: string, message?: string, sendDesktop = false): string {
    return this.showToast({ type: 'info', title, message, sendDesktop });
  }

  success(title: string, message?: string, sendDesktop = false): string {
    return this.showToast({ type: 'success', title, message, sendDesktop });
  }

  warning(title: string, message?: string, sendDesktop = false): string {
    return this.showToast({ type: 'warning', title, message, sendDesktop });
  }

  error(title: string, message?: string, sendDesktop = false): string {
    return this.showToast({ type: 'error', title, message, sendDesktop });
  }

  dismissToast(id: string): void {
    this.clearTimer(id);
    this.toasts = this.toasts.filter((t) => t.id !== id);
  }

  clearAllToasts(): void {
    for (const id of Array.from(this.toastTimers.keys())) {
      this.clearTimer(id);
    }
    this.toasts = [];
  }

  async sendDesktopNotification(title: string, body?: string, force = false): Promise<boolean> {
    if (!force && !this.settings.enable_desktop_notifications) {
      return false;
    }

    if (isTauriEnvironment()) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke<string>('notification_send_desktop', {
          title,
          body: body ?? null,
        });
        return true;
      } catch (err) {
        console.warn('Desktop notification dispatch failed:', err);
        return false;
      }
    }

    if (typeof window === 'undefined' || !('Notification' in window)) {
      return false;
    }

    try {
      if (Notification.permission === 'granted') {
        new Notification(title, { body });
        return true;
      }
      if (Notification.permission !== 'denied') {
        const permission = await Notification.requestPermission();
        if (permission === 'granted') {
          new Notification(title, { body });
          return true;
        }
      }
    } catch (err) {
      console.warn('Failed to dispatch browser desktop notification:', err);
    }

    return false;
  }

  async sendTestDesktopNotification(title: string, body?: string): Promise<boolean> {
    return this.sendDesktopNotification(title, body, true);
  }

  async updateTrayStatus(tooltip?: string): Promise<void> {
    if (isTauriEnvironment()) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke('tray_update_status', { tooltip });
      } catch (err) {
        console.warn('Failed to update tray status:', err);
      }
    }
  }
}

export const notificationService = new NotificationService();
