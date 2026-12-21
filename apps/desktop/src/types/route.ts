/**
 * TypeScript contracts for LocOps Reverse-Proxy Routes (LOC-0041, LOC-0062).
 */

export type HeaderDirection = 'request' | 'response';

export interface HeaderRule {
  name: string;
  value: string;
  direction: HeaderDirection;
}

export type TlsMode = 'Auto' | 'InternalCa' | 'CustomCert' | 'Disabled';

export type RouteStatus = 'Active' | 'Inactive' | 'Degraded' | 'Error';

export interface UpstreamTarget {
  host: string;
  port: number;
}

export interface Route {
  id: string;
  project_id: string;
  domain: string;
  target: UpstreamTarget;
  tls_mode: TlsMode;
  status: RouteStatus;
  created_at_epoch_s: number;
  websocket_support: boolean;
  custom_headers: HeaderRule[];
}

export interface BackendProbeResult {
  target: UpstreamTarget;
  is_reachable: boolean;
  latency_ms: number | null;
  message: string;
}

export interface RoutePreviewResult {
  active_routes_count: number;
  caddyfile_preview: string;
  is_valid: boolean;
  diagnostics: string[];
  config_hash: string;
}

export interface CreateRoutePayload {
  projectId: string;
  domain: string;
  targetHost: string;
  targetPort: number;
  tlsMode?: string;
  websocketSupport?: boolean;
  customHeaders?: HeaderRule[];
  autoApply?: boolean;
}

export interface UpdateRoutePayload {
  id: string;
  projectId?: string;
  domain: string;
  targetHost: string;
  targetPort: number;
  tlsMode?: string;
  websocketSupport?: boolean;
  customHeaders?: HeaderRule[];
  autoApply?: boolean;
}

export interface RouteDraft {
  domain: string;
  targetHost: string;
  targetPort: number;
  tlsMode: TlsMode;
  preferredProjectName?: string | null;
  sourceLabel?: string | null;
  cautionNotice?: string | null;
  cautionVariant?: 'warning' | 'info';
  initialProbe?: BackendProbeResult | null;
}
