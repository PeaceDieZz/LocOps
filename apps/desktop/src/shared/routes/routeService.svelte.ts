/**
 * Reactive Route Service (Svelte 5) - LOC-0041.
 *
 * Coordinates reverse-proxy route management, backend reachability probes,
 * candidate Caddyfile preview, and loopback Gateway synchronization.
 */

import { invoke } from '@tauri-apps/api/core';
import type {
  BackendProbeResult,
  CreateRoutePayload,
  Route,
  RoutePreviewResult,
  TlsMode,
  UpdateRoutePayload,
} from '../../types/route';
import { formatAppError } from '../i18n/localizationService.svelte';
import { domainService } from '../domains/domainService.svelte';

export function isLocalDomain(raw: string): boolean {
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, '');
  const slashIdx = cleaned.indexOf('/');
  if (slashIdx >= 0) cleaned = cleaned.slice(0, slashIdx);
  if (cleaned.startsWith('[') && cleaned.includes(']')) {
    cleaned = cleaned.slice(1, cleaned.indexOf(']'));
  } else if (cleaned.includes(':')) {
    cleaned = cleaned.split(':')[0] ?? cleaned;
  }
  cleaned = cleaned.replace(/\.+$/, '');
  if (!cleaned) return false;
  return (
    cleaned === 'localhost' ||
    cleaned.endsWith('.localhost') ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    cleaned.endsWith('.test') ||
    cleaned.endsWith('.lan') ||
    cleaned.endsWith('.home.arpa') ||
    cleaned === '127.0.0.1' ||
    cleaned === '::1'
  );
}

export function serializeTlsMode(mode: TlsMode): string {
  switch (mode) {
    case 'Auto':
      return 'auto';
    case 'InternalCa':
      return 'internal_ca';
    case 'CustomCert':
      return 'custom_cert';
    case 'Disabled':
      return 'disabled';
  }
}

class RouteService {
  routes = $state<Route[]>([]);
  isLoading = $state(false);
  isSyncing = $state(false);
  error = $state<string | null>(null);
  lastProbeResults = $state<Record<string, BackendProbeResult>>({});

  /**
   * Lists routes directly without modifying shared loading state.
   */
  async listRoutes(projectId?: string): Promise<Route[]> {
    return invoke<Route[]>('routes_list', { projectId: projectId ?? null });
  }

  /**
   * Loads all routes from storage, optionally filtered by project.
   */
  async loadRoutes(projectId?: string): Promise<Route[]> {
    this.isLoading = true;
    try {
      const result = await invoke<Route[]>('routes_list', { projectId: projectId ?? null });
      this.routes = result;
      this.error = null;
      return result;
    } catch (e) {
      console.error('Failed to load routes from backend:', e);
      this.error = formatAppError(e);
      return this.routes;
    } finally {
      this.isLoading = false;
    }
  }

  /**
   * Retrieves a single route by ID.
   */
  async getRoute(id: string): Promise<Route | null> {
    try {
      return await invoke<Route | null>('routes_get', { id });
    } catch (e) {
      console.error(`Failed to get route ${id}:`, e);
      return null;
    }
  }

  /**
   * Creates a new route with optional Gateway sync and auto-syncs the domain registry.
   */
  async createRoute(payload: CreateRoutePayload): Promise<Route> {
    this.isSyncing = true;
    try {
      const created = await invoke<Route>('routes_create', { payload });
      await this.loadRoutes();
      // Auto-refresh domain registry
      domainService.loadDomains().catch(() => {});
      return created;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Updates an existing route and optionally updates the Gateway.
   */
  async updateRoute(payload: UpdateRoutePayload): Promise<Route> {
    this.isSyncing = true;
    try {
      const updated = await invoke<Route>('routes_update', { payload });
      await this.loadRoutes();
      domainService.loadDomains().catch(() => {});
      return updated;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Deletes a route by ID and updates the Gateway configuration.
   */
  async deleteRoute(id: string, autoApply = true): Promise<boolean> {
    this.isSyncing = true;
    try {
      const deleted = await invoke<boolean>('routes_delete', { id, autoApply });
      if (deleted) {
        this.routes = this.routes.filter((r) => r.id !== id);
        domainService.loadDomains().catch(() => {});
      }
      return deleted;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Toggles the operational status of a route (Active <-> Inactive).
   */
  async toggleStatus(id: string, enabled: boolean, autoApply = true): Promise<Route> {
    this.isSyncing = true;
    try {
      const updated = await invoke<Route>('routes_toggle_status', { id, enabled, autoApply });
      this.routes = this.routes.map((r) => (r.id === id ? updated : r));
      return updated;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Atomically toggles all routes belonging to a specific project.
   */
  async toggleProjectRoutes(
    projectId: string,
    enabled: boolean,
    autoApply = true
  ): Promise<Route[]> {
    this.isSyncing = true;
    try {
      const updated = await invoke<Route[]>('routes_toggle_project_status', {
        projectId,
        enabled,
        autoApply,
      });
      if (updated.length > 0) {
        const byId = new Map(updated.map((r) => [r.id, r]));
        this.routes = this.routes.map((r) => byId.get(r.id) ?? r);
      }
      return updated;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Tests socket reachability to an upstream backend target (e.g. 127.0.0.1:3000).
   */
  async probeBackend(host: string, port: number, timeoutMs = 1500): Promise<BackendProbeResult> {
    const key = `${host}:${port}`;
    try {
      const result = await invoke<BackendProbeResult>('routes_probe_backend', {
        host,
        port,
        timeoutMs,
      });
      this.lastProbeResults[key] = result;
      return result;
    } catch (e) {
      const errRes: BackendProbeResult = {
        target: { host, port },
        is_reachable: false,
        latency_ms: null,
        message: String(e),
      };
      this.lastProbeResults[key] = errRes;
      return errRes;
    }
  }

  /**
   * Generates a preview of the candidate Caddyfile from all active routes.
   */
  async previewCaddyfile(): Promise<RoutePreviewResult> {
    return await invoke<RoutePreviewResult>('routes_preview_caddyfile');
  }

  /**
   * Atomically synchronizes all active routes to the Gateway Provider.
   */
  async applyToGateway(): Promise<{
    applied: boolean;
    message: string;
    active_routes_count: number;
  }> {
    this.isSyncing = true;
    try {
      const outcome = await invoke<{
        applied: boolean;
        message: string;
        active_routes_count: number;
      }>('routes_apply_to_gateway');
      await this.loadRoutes();
      return outcome;
    } finally {
      this.isSyncing = false;
    }
  }

  /**
   * Retrieves the last cached probe result for an upstream target.
   */
  getCachedProbe(host: string, port: number): BackendProbeResult | undefined {
    return this.lastProbeResults[`${host}:${port}`];
  }
}

export const routeService = new RouteService();
