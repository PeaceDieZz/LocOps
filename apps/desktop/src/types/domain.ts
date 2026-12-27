/**
 * LocOps Domain & Application TypeScript Contracts.
 *
 * Synchronized with Rust core models in `crates/locops-core/src/domain/models.rs`.
 */

export type ProjectId = string;
export type RouteId = string;
export type DomainName = string;

export interface UpstreamTarget {
  host: string;
  port: number;
}

export type TlsMode = 'InternalCa' | 'CustomCert' | 'Disabled';

export type RouteStatus = 'Active' | 'Inactive' | 'Degraded' | 'Error';

export interface Project {
  id: ProjectId;
  name: string;
  root_path: string | null;
  icon: string;
  icon_color?: string;
  sort_order?: number;
  created_at_epoch_s: number;
}

export interface Route {
  id: RouteId;
  project_id: ProjectId;
  domain: DomainName;
  target: UpstreamTarget;
  tls_mode: TlsMode;
  status: RouteStatus;
  created_at_epoch_s: number;
}

export interface RegisterRouteCommand {
  project_id: ProjectId;
  domain: string;
  target_host: string;
  target_port: number;
  tls_mode: TlsMode;
}

export type ChangeOperation = 'Create' | 'Update' | 'Delete';

export interface ChangeRecord {
  operation: ChangeOperation;
  route_id: RouteId;
  baseline_route: Route | null;
  candidate_route: Route | null;
  timestamp_epoch_s: number;
}

export interface StorageInfo {
  db_path: string;
  schema_version: number;
  projects_count: number;
  routes_count: number;
}

export interface LogInfo {
  log_dir: string;
  active_file: string | null;
  file_count: number;
  total_size_bytes: number;
}

export interface AppPathsInfo {
  data_dir: string;
  config_dir: string;
  log_dir: string;
  cache_dir: string;
  database_path: string;
  settings_path: string;
  bundled_caddy_dir: string | null;
}

export interface LocaleMetadata {
  tag: string;
  native_name?: string;
  nativeName?: string;
  english_name?: string;
  englishName?: string;
  direction?: 'ltr' | 'rtl';
  flag?: string | null;
  countryCode?: string | null;
  country_code?: string | null;
  schema_version?: number;
  schemaVersion?: number;
}

export interface LocalePack extends Partial<LocaleMetadata> {
  tag?: string;
  native_name?: string;
  nativeName?: string;
  english_name?: string;
  englishName?: string;
  direction?: 'ltr' | 'rtl';
  flag?: string | null;
  schema_version?: number;
  schemaVersion?: number;
  metadata?: LocaleMetadata;
  messages: Record<string, string>;
}

export interface LocaleSummary {
  tag: string;
  native_name: string;
  english_name: string;
  direction: 'ltr' | 'rtl';
  flag?: string | null;
  is_builtin: boolean;
  completeness_pct: number;
  total_keys: number;
  missing_keys_count: number;
}

export interface LocaleDiagnostic {
  file_name: string;
  error_code: string;
  message: string;
}

export interface LocaleCatalog {
  locales: LocaleSummary[];
  diagnostics: LocaleDiagnostic[];
  user_locales_dir: string;
}

// --- Domain Registry and DNS Diagnostics (LOC-0040) ---

export type DomainKind = 'localhost' | 'local_tld' | 'public_fqdn';

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME';

export type DnsQueryStatus =
  'resolved' | 'nx_domain' | 'no_records' | 'timeout' | 'server_failure' | 'network_error';

export type IssueSeverity = 'info' | 'warning' | 'error';

export type DnsIssueKind =
  | 'not_resolving'
  | 'points_to_external_ip'
  | 'missing_hosts_entry'
  | 'hosts_file_mismatch'
  | 'ipv6_mismatch'
  | 'cname_chain'
  | 'rfc6761_loopback_ready'
  | 'vpn_fake_ip_detected';

export interface DnsIssue {
  kind: DnsIssueKind;
  severity: IssueSeverity;
  message: string;
  remediation_hint: string;
}

export interface HostsFileEntry {
  ip: string;
  hostname: string;
  line_number: number;
  is_locops_managed?: boolean;
}

export type HostsMutationStatus =
  | {
      kind:
        'added' | 'already_managed' | 'already_exists_external_loopback' | 'removed' | 'not_found';
    }
  | {
      kind: 'conflict_external_ip';
      existing_ip: string;
      line_number: number;
    };

export interface HostsMutationOutcome {
  domain: string;
  status: HostsMutationStatus;
  hosts_path: string;
  managed_count: number;
}

export const MANAGED_HOSTS_LOCAL_TLDS = [
  '.local',
  '.test',
  '.internal',
  '.lan',
  '.home.arpa',
] as const;

export function isEligibleForManagedHosts(raw: string): boolean {
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned || /\s|[#*\\/]/.test(cleaned)) return false;
  if (cleaned === 'localhost' || cleaned.endsWith('.localhost')) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) || cleaned.includes(':')) return false;
  const rfc1123Label =
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
  if (!rfc1123Label.test(cleaned)) return false;
  return MANAGED_HOSTS_LOCAL_TLDS.some(
    (tld) => cleaned.endsWith(tld) && cleaned.length > tld.length
  );
}

export interface HostsFileInspection {
  path: string;
  exists: boolean;
  total_entries: number;
  matching_entries: HostsFileEntry[];
}

export interface EndpointProbeReport {
  target_address: string;
  target_reachable: boolean;
  target_latency_ms?: number | null;
  target_error?: string | null;
  gateway_http_reachable: boolean;
  gateway_https_reachable: boolean;
}

export interface DnsDiagnosticResult {
  domain: string;
  kind: DomainKind;
  query_status: DnsQueryStatus;
  system_ips?: string[];
  a_records: string[];
  aaaa_records: string[];
  cname_records: string[];
  public_dns_via_doh?: boolean;
  is_loopback: boolean;
  matches_expected_ip: boolean;
  expected_ips: string[];
  hosts_file: HostsFileInspection;
  issues: DnsIssue[];
  latency_ms: number;
  checked_at_epoch_s: number;
  endpoint_probe?: EndpointProbeReport | null;
}

export interface DomainRegistryEntry {
  domain: string;
  kind: DomainKind;
  expected_ip: string | null;
  assigned_route_id: string | null;
  assigned_project_id: string | null;
  notes: string | null;
  created_at_epoch_s: number;
  last_diagnostic: DnsDiagnosticResult | null;
}
