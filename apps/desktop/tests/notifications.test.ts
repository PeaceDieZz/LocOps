import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { notificationService } from '../src/shared/notifications/notificationService.svelte';
import { DEFAULT_NOTIFICATION_SETTINGS } from '../src/types/notifications';

describe('Notification and Tray Foundation (LOC-0017)', () => {
  let mockStorage: Record<string, string>;

  beforeEach(() => {
    mockStorage = {};
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => mockStorage[key] ?? null,
      setItem: (key: string, value: string) => {
        mockStorage[key] = value;
      },
      removeItem: (key: string) => {
        delete mockStorage[key];
      },
      clear: () => {
        mockStorage = {};
      },
    });
    vi.stubGlobal('window', {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    notificationService.clearAllToasts();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('provides sensible default notification and tray settings', () => {
    expect(DEFAULT_NOTIFICATION_SETTINGS.minimize_to_tray).toBe(true);
    expect(DEFAULT_NOTIFICATION_SETTINGS.enable_desktop_notifications).toBe(true);
    expect(DEFAULT_NOTIFICATION_SETTINGS.notify_gateway_status).toBe(true);
    expect(DEFAULT_NOTIFICATION_SETTINGS.notify_project_events).toBe(true);
  });

  it('creates and manages toasts with unique IDs and timestamps', () => {
    expect(notificationService.toasts).toHaveLength(0);

    const id1 = notificationService.info('Info Title', 'Info message');
    expect(id1).toBeDefined();
    expect(notificationService.toasts).toHaveLength(1);
    expect(notificationService.toasts[0]?.type).toBe('info');
    expect(notificationService.toasts[0]?.title).toBe('Info Title');
    expect(notificationService.toasts[0]?.message).toBe('Info message');
    expect(notificationService.toasts[0]?.timestamp).toBeGreaterThan(0);

    const id2 = notificationService.success('Success Title');
    expect(notificationService.toasts).toHaveLength(2);
    expect(notificationService.toasts[1]?.type).toBe('success');
    expect(id2).not.toBe(id1);

    const id3 = notificationService.warning('Warning Title');
    expect(notificationService.toasts).toHaveLength(3);
    expect(notificationService.toasts[2]?.type).toBe('warning');
    expect(id3).not.toBe(id2);

    const id4 = notificationService.error('Error Title');
    expect(notificationService.toasts).toHaveLength(4);
    expect(notificationService.toasts[3]?.type).toBe('error');
    expect(id4).not.toBe(id3);
  });

  it('dismisses a toast by ID', () => {
    const id1 = notificationService.info('First');
    const id2 = notificationService.info('Second');
    expect(notificationService.toasts).toHaveLength(2);

    notificationService.dismissToast(id1);
    expect(notificationService.toasts).toHaveLength(1);
    expect(notificationService.toasts[0]?.id).toBe(id2);
  });

  it('clears all active toasts', () => {
    notificationService.info('1');
    notificationService.info('2');
    notificationService.info('3');
    expect(notificationService.toasts).toHaveLength(3);

    notificationService.clearAllToasts();
    expect(notificationService.toasts).toHaveLength(0);
  });

  it('updates notification settings and persists to storage', async () => {
    await notificationService.updateSettings({
      minimize_to_tray: false,
      notify_project_events: false,
    });

    expect(notificationService.settings.minimize_to_tray).toBe(false);
    expect(notificationService.settings.notify_project_events).toBe(false);
    expect(notificationService.settings.enable_desktop_notifications).toBe(true);

    const saved = localStorage.getItem('locops_notification_settings');
    expect(saved).not.toBeNull();
    const parsed = JSON.parse(saved!);
    expect(parsed.minimize_to_tray).toBe(false);
    expect(parsed.notify_project_events).toBe(false);
    expect(parsed.enable_desktop_notifications).toBe(true);
  });

  it('caps visible toast stack at 5 and supports pauseToast / resumeToast', () => {
    vi.useFakeTimers();
    try {
      for (let i = 1; i <= 7; i++) {
        notificationService.showToast({
          type: 'info',
          title: `Toast ${i}`,
          durationMs: 3000,
        });
      }

      expect(notificationService.toasts).toHaveLength(5);
      expect(notificationService.toasts.map((t) => t.title)).toEqual([
        'Toast 3',
        'Toast 4',
        'Toast 5',
        'Toast 6',
        'Toast 7',
      ]);

      const targetId = notificationService.toasts[0]!.id;
      vi.advanceTimersByTime(1500);
      notificationService.pauseToast(targetId);
      expect(notificationService.toasts.find((t) => t.id === targetId)?.paused).toBe(true);

      vi.advanceTimersByTime(5000);
      expect(notificationService.toasts.some((t) => t.id === targetId)).toBe(true);

      notificationService.resumeToast(targetId);
      expect(notificationService.toasts.find((t) => t.id === targetId)?.paused).toBe(false);

      vi.advanceTimersByTime(1400);
      expect(notificationService.toasts.some((t) => t.id === targetId)).toBe(true);

      vi.advanceTimersByTime(200);
      expect(notificationService.toasts.some((t) => t.id === targetId)).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });
});
