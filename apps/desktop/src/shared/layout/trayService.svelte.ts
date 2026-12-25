import { invoke } from '@tauri-apps/api/core';

class TrayService {
  async resizeMenu(height: number): Promise<void> {
    await invoke('tray_resize_menu', { height });
  }

  async getMainVisible(): Promise<boolean> {
    return invoke<boolean>('tray_get_main_visible');
  }

  async getMinimizeToTray(): Promise<boolean> {
    return invoke<boolean>('tray_get_minimize_to_tray');
  }

  async toggleMainWindow(): Promise<boolean> {
    return invoke<boolean>('tray_toggle_main_window');
  }

  async showMainAndNavigate(view: string): Promise<void> {
    await invoke('tray_show_main_and_navigate', { view });
  }

  async setMinimizeToTray(enabled: boolean): Promise<void> {
    await invoke('tray_set_minimize_to_tray', { enabled });
  }

  async quitApp(): Promise<void> {
    await invoke('tray_quit_app');
  }

  async hideMenu(): Promise<void> {
    await invoke('tray_hide_menu');
  }

  async updateStatus(tooltip: string, statusLabel: string): Promise<void> {
    await invoke('tray_update_status', { tooltip, statusLabel });
  }
}

export const trayService = new TrayService();
