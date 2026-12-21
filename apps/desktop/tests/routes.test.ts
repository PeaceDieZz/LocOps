import { describe, it, expect, vi, beforeEach } from 'vitest';
import type {
  BackendProbeResult,
  CreateRoutePayload,
  HeaderRule,
  Route,
  RoutePreviewResult,
  UpdateRoutePayload,
} from '../src/types/route';

// Mock @tauri-apps/api/core
const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

// Mock domainService to observe side effects without network/IPC issues
vi.mock('../src/shared/domains/domainService.svelte', () => ({
  domainService: {
    loadDomains: vi.fn().mockResolvedValue([]),
  },
}));

import {
  isLocalDomain,
  routeService,
  serializeTlsMode,
} from '../src/shared/routes/routeService.svelte';
import { domainService } from '../src/shared/domains/domainService.svelte';

describe('Route Domain Contracts & Typing', () => {
  it('serializes all TlsMode variants to canonical snake_case IPC strings', () => {
    expect(serializeTlsMode('Auto')).toBe('auto');
    expect(serializeTlsMode('InternalCa')).toBe('internal_ca');
    expect(serializeTlsMode('CustomCert')).toBe('custom_cert');
    expect(serializeTlsMode('Disabled')).toBe('disabled');
  });
  it('correctly models Route with WebSocket and Custom Headers', () => {
    const headers: HeaderRule[] = [
      { name: 'X-Forwarded-Proto', value: 'https', direction: 'request' },
      { name: 'X-Powered-By', value: 'LocOps', direction: 'response' },
    ];

    const route: Route = {
      id: 'route-abc-123',
      project_id: 'proj-xyz',
      domain: 'api.locops.internal',
      target: { host: '127.0.0.1', port: 8080 },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000000,
      websocket_support: true,
      custom_headers: headers,
    };

    expect(route.id).toBe('route-abc-123');
    expect(route.domain).toBe('api.locops.internal');
    expect(route.target.port).toBe(8080);
    expect(route.websocket_support).toBe(true);
    expect(route.custom_headers).toHaveLength(2);
    expect(route.custom_headers[0]?.direction).toBe('request');
    expect(route.custom_headers[1]?.direction).toBe('response');

    const serialized = JSON.stringify(route);
    const deserialized = JSON.parse(serialized) as Route;
    expect(deserialized).toEqual(route);
  });

  it('correctly models BackendProbeResult and RoutePreviewResult', () => {
    const probe: BackendProbeResult = {
      target: { host: '127.0.0.1', port: 3000 },
      is_reachable: true,
      latency_ms: 12,
      message: 'TCP socket reachable in 12ms',
    };

    expect(probe.is_reachable).toBe(true);
    expect(probe.latency_ms).toBe(12);

    const preview: RoutePreviewResult = {
      active_routes_count: 3,
      caddyfile_preview: 'app.local {\n  reverse_proxy 127.0.0.1:3000\n}\n',
      is_valid: true,
      diagnostics: [],
      config_hash: 'a1b2c3d4e5f6',
    };

    expect(preview.active_routes_count).toBe(3);
    expect(preview.is_valid).toBe(true);
    expect(preview.config_hash).toBe('a1b2c3d4e5f6');
  });
});

describe('RouteService Reactive Operations', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    routeService.routes = [];
    routeService.isLoading = false;
    routeService.isSyncing = false;
    routeService.lastProbeResults = {};
  });

  it('loads routes and populates state', async () => {
    const mockRoutes: Route[] = [
      {
        id: 'r1',
        project_id: 'p1',
        domain: 'app.localhost',
        target: { host: '127.0.0.1', port: 3000 },
        tls_mode: 'InternalCa',
        status: 'Active',
        created_at_epoch_s: 1700000000,
        websocket_support: true,
        custom_headers: [],
      },
    ];

    mockInvoke.mockResolvedValueOnce(mockRoutes);

    const result = await routeService.loadRoutes();

    expect(mockInvoke).toHaveBeenCalledWith('routes_list', { projectId: null });
    expect(result).toEqual(mockRoutes);
    expect(routeService.routes).toEqual(mockRoutes);
    expect(routeService.isLoading).toBe(false);
  });

  it('retrieves a single route by ID', async () => {
    const mockRoute: Route = {
      id: 'r-single',
      project_id: 'p1',
      domain: 'single.local',
      target: { host: '127.0.0.1', port: 4000 },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000000,
      websocket_support: false,
      custom_headers: [],
    };

    mockInvoke.mockResolvedValueOnce(mockRoute);

    const res = await routeService.getRoute('r-single');
    expect(mockInvoke).toHaveBeenCalledWith('routes_get', { id: 'r-single' });
    expect(res).toEqual(mockRoute);
  });

  it('creates a route, refreshes route list, and triggers domain reload', async () => {
    const payload: CreateRoutePayload = {
      projectId: 'proj-1',
      domain: 'created.local',
      targetHost: '127.0.0.1',
      targetPort: 5000,
      tlsMode: 'InternalCa',
      websocketSupport: true,
      customHeaders: [{ name: 'X-LocOps', value: '1', direction: 'request' }],
      autoApply: true,
    };

    const newRoute: Route = {
      id: 'new-id',
      project_id: 'proj-1',
      domain: 'created.local',
      target: { host: '127.0.0.1', port: 5000 },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000100,
      websocket_support: true,
      custom_headers: payload.customHeaders ?? [],
    };

    mockInvoke.mockResolvedValueOnce(newRoute);
    mockInvoke.mockResolvedValueOnce([newRoute]);

    const created = await routeService.createRoute(payload);

    expect(mockInvoke).toHaveBeenCalledWith('routes_create', { payload });
    expect(created).toEqual(newRoute);
    expect(routeService.routes).toHaveLength(1);
    expect(domainService.loadDomains).toHaveBeenCalled();
  });

  it('updates a route and reloads list', async () => {
    const updatePayload: UpdateRoutePayload = {
      id: 'r-existing',
      domain: 'updated.local',
      targetHost: '127.0.0.1',
      targetPort: 5001,
      tlsMode: 'InternalCa',
      websocketSupport: false,
      customHeaders: [],
      autoApply: true,
    };

    const updatedRoute: Route = {
      id: 'r-existing',
      project_id: 'proj-1',
      domain: 'updated.local',
      target: { host: '127.0.0.1', port: 5001 },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000200,
      websocket_support: false,
      custom_headers: [],
    };

    mockInvoke.mockResolvedValueOnce(updatedRoute);
    mockInvoke.mockResolvedValueOnce([updatedRoute]);

    const res = await routeService.updateRoute(updatePayload);

    expect(mockInvoke).toHaveBeenCalledWith('routes_update', { payload: updatePayload });
    expect(res).toEqual(updatedRoute);
    expect(routeService.routes).toEqual([updatedRoute]);
    expect(domainService.loadDomains).toHaveBeenCalled();
  });

  it('deletes a route and updates local state without full reload', async () => {
    routeService.routes = [
      {
        id: 'to-delete',
        project_id: 'proj-1',
        domain: 'remove.local',
        target: { host: '127.0.0.1', port: 9000 },
        tls_mode: 'Disabled',
        status: 'Active',
        created_at_epoch_s: 1700000000,
        websocket_support: true,
        custom_headers: [],
      },
      {
        id: 'keep-me',
        project_id: 'proj-1',
        domain: 'keep.local',
        target: { host: '127.0.0.1', port: 9001 },
        tls_mode: 'Disabled',
        status: 'Active',
        created_at_epoch_s: 1700000000,
        websocket_support: true,
        custom_headers: [],
      },
    ];

    mockInvoke.mockResolvedValueOnce(true);

    const deleted = await routeService.deleteRoute('to-delete', true);

    expect(mockInvoke).toHaveBeenCalledWith('routes_delete', { id: 'to-delete', autoApply: true });
    expect(deleted).toBe(true);
    expect(routeService.routes).toHaveLength(1);
    expect(routeService.routes[0]?.id).toBe('keep-me');
    expect(domainService.loadDomains).toHaveBeenCalled();
  });

  it('toggles operational status between Active and Inactive', async () => {
    const existingRoute: Route = {
      id: 'toggle-r',
      project_id: 'proj-1',
      domain: 'toggle.local',
      target: { host: '127.0.0.1', port: 8080 },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000000,
      websocket_support: true,
      custom_headers: [],
    };
    routeService.routes = [existingRoute];

    const toggledRoute: Route = {
      ...existingRoute,
      status: 'Inactive',
    };

    mockInvoke.mockResolvedValueOnce(toggledRoute);

    const result = await routeService.toggleStatus('toggle-r', false, true);

    expect(mockInvoke).toHaveBeenCalledWith('routes_toggle_status', {
      id: 'toggle-r',
      enabled: false,
      autoApply: true,
    });
    expect(result.status).toBe('Inactive');
    expect(routeService.routes[0]?.status).toBe('Inactive');
  });

  it('probes backend upstream target and records result', async () => {
    const probeResult: BackendProbeResult = {
      target: { host: '127.0.0.1', port: 3000 },
      is_reachable: true,
      latency_ms: 5,
      message: 'TCP socket reachable in 5ms',
    };

    mockInvoke.mockResolvedValueOnce(probeResult);

    const res = await routeService.probeBackend('127.0.0.1', 3000, 1000);

    expect(mockInvoke).toHaveBeenCalledWith('routes_probe_backend', {
      host: '127.0.0.1',
      port: 3000,
      timeoutMs: 1000,
    });
    expect(res).toEqual(probeResult);
    expect(routeService.getCachedProbe('127.0.0.1', 3000)).toEqual(probeResult);
  });

  it('handles backend probe failure gracefully with unreachable result', async () => {
    mockInvoke.mockRejectedValueOnce(new Error('Connection refused'));

    const res = await routeService.probeBackend('127.0.0.1', 9999, 500);

    expect(res.is_reachable).toBe(false);
    expect(res.latency_ms).toBeNull();
    expect(res.message).toContain('Connection refused');
    expect(routeService.getCachedProbe('127.0.0.1', 9999)?.is_reachable).toBe(false);
  });

  it('classifies local vs public domains accurately for TLS mode defaults', () => {
    expect(isLocalDomain('localhost')).toBe(true);
    expect(isLocalDomain('api.localhost')).toBe(true);
    expect(isLocalDomain('app.local')).toBe(true);
    expect(isLocalDomain('dev.test')).toBe(true);
    expect(isLocalDomain('service.internal')).toBe(true);
    expect(isLocalDomain('127.0.0.1')).toBe(true);
    expect(isLocalDomain('https://app.localhost:8443/path')).toBe(true);
    expect(isLocalDomain('example.com')).toBe(false);
    expect(isLocalDomain('api.mysite.org')).toBe(false);
    expect(isLocalDomain('')).toBe(false);
  });

  it('previews Caddyfile and applies configuration to Gateway', async () => {
    const previewData: RoutePreviewResult = {
      active_routes_count: 2,
      caddyfile_preview: 'preview-content',
      is_valid: true,
      diagnostics: [],
      config_hash: 'hash123',
    };

    mockInvoke.mockResolvedValueOnce(previewData);
    const preview = await routeService.previewCaddyfile();
    expect(mockInvoke).toHaveBeenCalledWith('routes_preview_caddyfile');
    expect(preview).toEqual(previewData);

    const applyResult = {
      applied: true,
      message: 'Successfully applied 2 routes to Gateway',
      active_routes_count: 2,
    };
    mockInvoke.mockResolvedValueOnce(applyResult);
    mockInvoke.mockResolvedValueOnce([]);

    const outcome = await routeService.applyToGateway();
    expect(mockInvoke).toHaveBeenCalledWith('routes_apply_to_gateway');
    expect(outcome).toEqual(applyResult);
  });
});
