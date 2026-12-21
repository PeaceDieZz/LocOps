import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NavigationState, handleNavigationKey } from '../src/shared/layout/navigation.svelte';
import type { NavigationView } from '../src/types/navigation';

describe('Navigation State & Shortcuts (LOC-0011)', () => {
  let nav: NavigationState;

  beforeEach(() => {
    nav = new NavigationState();
  });

  it('initializes with projects as default active view', () => {
    expect(nav.currentView).toBe('projects');
  });

  it('updates current view on setView', () => {
    nav.setView('routes');
    expect(nav.currentView).toBe('routes');

    nav.setView('gateway');
    expect(nav.currentView).toBe('gateway');

    nav.setView('ports');
    expect(nav.currentView).toBe('ports');

    nav.setView('docker');
    expect(nav.currentView).toBe('docker');

    nav.setView('settings');
    expect(nav.currentView).toBe('settings');

    nav.setView('projects');
    expect(nav.currentView).toBe('projects');
  });

  it('manages settingsTab sub-navigation properly', () => {
    expect(nav.settingsTab).toBe('appearance');

    nav.setSettingsTab('localization');
    expect(nav.settingsTab).toBe('localization');
    expect(nav.currentView).toBe('settings');

    nav.setSettingsTab('system');
    expect(nav.settingsTab).toBe('system');

    nav.setSettingsTab('storage');
    expect(nav.settingsTab).toBe('storage');

    nav.setSettingsTab('diagnostics');
    expect(nav.settingsTab).toBe('diagnostics');
  });

  it('handles Alt+1..6 keyboard shortcuts properly', () => {
    let capturedView: NavigationView | null = null;
    const onNavigate = (v: NavigationView) => {
      capturedView = v;
    };

    function createKeyEvent(
      key: string,
      altKey = true,
      ctrlKey = false,
      shiftKey = false,
      metaKey = false
    ): { event: KeyboardEvent; preventDefault: ReturnType<typeof vi.fn> } {
      const preventDefault = vi.fn();
      const event = {
        key,
        altKey,
        ctrlKey,
        shiftKey,
        metaKey,
        preventDefault,
      } as unknown as KeyboardEvent;
      return { event, preventDefault };
    }

    // Alt+1 -> projects
    const alt1 = createKeyEvent('1');
    expect(handleNavigationKey(alt1.event, onNavigate)).toBe(true);
    expect(alt1.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('projects');

    // Alt+2 -> routes
    const alt2 = createKeyEvent('2');
    expect(handleNavigationKey(alt2.event, onNavigate)).toBe(true);
    expect(alt2.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('routes');

    // Alt+3 -> gateway
    const alt3 = createKeyEvent('3');
    expect(handleNavigationKey(alt3.event, onNavigate)).toBe(true);
    expect(alt3.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('gateway');

    // Alt+4 -> ports
    const alt4 = createKeyEvent('4');
    expect(handleNavigationKey(alt4.event, onNavigate)).toBe(true);
    expect(alt4.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('ports');

    // Alt+5 -> docker
    const alt5 = createKeyEvent('5');
    expect(handleNavigationKey(alt5.event, onNavigate)).toBe(true);
    expect(alt5.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('docker');

    // Alt+6 -> settings
    const alt6 = createKeyEvent('6');
    expect(handleNavigationKey(alt6.event, onNavigate)).toBe(true);
    expect(alt6.preventDefault).toHaveBeenCalledTimes(1);
    expect(capturedView).toBe('settings');

    // Unrelated key Alt+7 -> false (no preventDefault)
    const alt7 = createKeyEvent('7');
    expect(handleNavigationKey(alt7.event, onNavigate)).toBe(false);
    expect(alt7.preventDefault).not.toHaveBeenCalled();

    // Ctrl+Alt+1 -> false (requires only Alt)
    const ctrlAlt1 = createKeyEvent('1', true, true);
    expect(handleNavigationKey(ctrlAlt1.event, onNavigate)).toBe(false);
    expect(ctrlAlt1.preventDefault).not.toHaveBeenCalled();

    // Shift+Alt+5 / Meta+Alt+5 -> false
    const shiftAlt5 = createKeyEvent('5', true, false, true, false);
    expect(handleNavigationKey(shiftAlt5.event, onNavigate)).toBe(false);
    expect(shiftAlt5.preventDefault).not.toHaveBeenCalled();

    const metaAlt5 = createKeyEvent('5', true, false, false, true);
    expect(handleNavigationKey(metaAlt5.event, onNavigate)).toBe(false);
    expect(metaAlt5.preventDefault).not.toHaveBeenCalled();

    // Regular '1' without Alt -> false
    const plain1 = createKeyEvent('1', false, false);
    expect(handleNavigationKey(plain1.event, onNavigate)).toBe(false);
    expect(plain1.preventDefault).not.toHaveBeenCalled();
  });

  it('tracks and clears highlightedRouteId via navigateToRoute / clearHighlightedRoute', () => {
    expect(nav.highlightedRouteId).toBeNull();

    nav.navigateToRoute('route-123');
    expect(nav.currentView).toBe('routes');
    expect(nav.highlightedRouteId).toBe('route-123');

    nav.clearHighlightedRoute();
    expect(nav.highlightedRouteId).toBeNull();
  });
});
