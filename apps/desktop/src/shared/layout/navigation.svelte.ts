import type { NavigationView, SettingsTab } from '../../types/navigation';

/**
 * Reactive navigation state managed with Svelte 5 Runes.
 */
export class NavigationState {
  currentView = $state<NavigationView>('projects');
  settingsTab = $state<SettingsTab>('appearance');
  highlightedRouteId = $state<string | null>(null);
  pendingDiagnosticTarget = $state<{ routeId?: string; domain?: string } | null>(null);

  setView(view: NavigationView): void {
    this.currentView = view;
  }

  setSettingsTab(tab: SettingsTab): void {
    this.currentView = 'settings';
    this.settingsTab = tab;
  }

  navigateToRoute(routeId: string): void {
    this.highlightedRouteId = routeId;
    this.currentView = 'routes';
  }

  clearHighlightedRoute(): void {
    this.highlightedRouteId = null;
  }

  navigateToDiagnostics(target?: { routeId?: string; domain?: string }): void {
    this.pendingDiagnosticTarget = target ?? null;
    this.settingsTab = 'diagnostics';
    this.currentView = 'settings';
  }

  consumePendingDiagnosticTarget(): { routeId?: string; domain?: string } | null {
    const target = this.pendingDiagnosticTarget;
    this.pendingDiagnosticTarget = null;
    return target;
  }
}

export const navigationStore = new NavigationState();

/**
 * Handles global Alt+1..6 keyboard shortcuts for rapid view switching.
 */
export function handleNavigationKey(
  event: KeyboardEvent,
  onNavigate: (view: NavigationView) => void
): boolean {
  if (event.altKey && !event.ctrlKey && !event.shiftKey && !event.metaKey) {
    switch (event.key) {
      case '1':
        onNavigate('projects');
        event.preventDefault();
        return true;
      case '2':
        onNavigate('routes');
        event.preventDefault();
        return true;
      case '3':
        onNavigate('gateway');
        event.preventDefault();
        return true;
      case '4':
        onNavigate('ports');
        event.preventDefault();
        return true;
      case '5':
        onNavigate('docker');
        event.preventDefault();
        return true;
      case '6':
        onNavigate('settings');
        event.preventDefault();
        return true;
    }
  }
  return false;
}
