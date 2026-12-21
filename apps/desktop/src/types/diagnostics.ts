import type { DnsDiagnosticResult, DomainKind } from './domain';
import type { TlsMode } from './route';

export type DiagnosticStageKind =
  'dns' | 'gateway' | 'firewall' | 'tcp_gateway' | 'tls' | 'http' | 'backend';

export type DiagnosticStatus = 'healthy' | 'warning' | 'error' | 'skipped';

export type RootCauseCode =
  | 'all_healthy'
  | 'route_inactive'
  | 'gateway_not_running'
  | 'dns_missing_hosts_entry'
  | 'dns_unresolved'
  | 'dns_external_mismatch'
  | 'firewall_blocking_gateway'
  | 'gateway_listener_down'
  | 'tls_untrusted_local_ca'
  | 'tls_cert_expired'
  | 'tls_hostname_mismatch'
  | 'tls_handshake_failed'
  | 'backend_unreachable'
  | 'http_upstream_error';

export interface DiagnosticStageResult {
  stage: DiagnosticStageKind;
  status: DiagnosticStatus;
  latency_ms?: number | null;
  summary_code: string;
  summary: string;
  details: Record<string, string>;
  remediation_codes: string[];
}

export interface TlsProbeDetails {
  sni_domain: string;
  port: number;
  handshake_ok: boolean;
  tls_version?: string | null;
  alpn?: string | null;
  cert_subject_cn?: string | null;
  cert_issuer?: string | null;
  cert_sans: string[];
  cert_fingerprint_sha256?: string | null;
  not_before_epoch_s?: number | null;
  not_after_epoch_s?: number | null;
  days_until_expiry?: number | null;
  is_expired: boolean;
  hostname_matches: boolean;
  os_trusted: boolean;
  is_caddy_local_ca: boolean;
  chain_length: number;
  latency_ms?: number | null;
  error?: string | null;
}

export interface HttpProbeDetails {
  scheme: string;
  host_header: string;
  port: number;
  method: string;
  status_code?: number | null;
  status_reason?: string | null;
  latency_ms?: number | null;
  redirect_location?: string | null;
  server_header?: string | null;
  via_gateway: boolean;
  response_headers: Array<[string, string]>;
  error?: string | null;
}

export interface GatewayStageSnapshot {
  is_installed: boolean;
  is_running: boolean;
  admin_api_reachable: boolean;
  version?: string | null;
  route_configured: boolean;
  route_active: boolean;
}

export interface FirewallStageSnapshot {
  port80_state: string;
  port443_state: string;
  external_blocking_rules: string[];
  route_custom_ports_blocked: number[];
  inspected: boolean;
  details: string;
}

export interface NetworkDiagnosticReport {
  id: string;
  checked_at_epoch_s: number;
  domain: string;
  route_id?: string | null;
  domain_kind: DomainKind;
  tls_mode: TlsMode;
  overall_status: DiagnosticStatus;
  root_cause_code: RootCauseCode;
  root_cause_summary: string;
  remediation_codes: string[];
  stages: DiagnosticStageResult[];
  dns_details?: DnsDiagnosticResult | null;
  tls_details?: TlsProbeDetails | null;
  http_details?: HttpProbeDetails | null;
  gateway_snapshot: GatewayStageSnapshot;
  firewall_snapshot: FirewallStageSnapshot;
  total_duration_ms: number;
}

export interface NetworkDiagnosticRequest {
  routeId?: string | null;
  domain?: string | null;
  backendHost?: string | null;
  backendPort?: number | null;
  tlsMode?: string | null;
}

export interface DiagnosticBundlePreview {
  jsonContent: string;
  byteSize: number;
  redactionsCount: number;
  includesLogs: boolean;
  suggestedFilename: string;
}

export interface DiagnosticExportOutcome {
  savedPath: string;
  byteSize: number;
  redactionsCount: number;
}
