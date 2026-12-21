/**
 * Types and interfaces for the LocOps notification and tray system.
 */

export type NotificationType = 'info' | 'success' | 'warning' | 'error';

export interface NotificationItem {
  id: string;
  type: NotificationType;
  title: string;
  message?: string;
  timestamp: number;
  durationMs: number;
  paused?: boolean;
}

export interface NotificationSettings {
  minimize_to_tray: boolean;
  enable_desktop_notifications: boolean;
  notify_gateway_status: boolean;
  notify_project_events: boolean;
}

export const DEFAULT_NOTIFICATION_SETTINGS: NotificationSettings = {
  minimize_to_tray: true,
  enable_desktop_notifications: true,
  notify_gateway_status: true,
  notify_project_events: true,
};
