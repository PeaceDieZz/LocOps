import type { Route as DomainRoute } from './domain';
import type { Route as ManagedRoute, RouteStatus, TlsMode } from './route';
import type { ServiceStatus } from './platform';

/**
 * Categorization of the Gateway server engine.
 */
export type GatewayKind = 'caddy' | 'nginx' | 'traefik' | { custom: string };

/**
 * Normalized provider metadata.
 */
export interface GatewayProviderInfo {
  name: string;
  kind: GatewayKind;
  version: string | null;
  binary_path: string | null;
}

/**
 * Management mode describing how LocOps interacts with the Gateway configuration.
 */
export type GatewayManagementMode = 'locops_managed' | 'externally_managed' | 'hybrid';

/**
 * Explicit declarative capabilities published by a Gateway Provider.
 */
export interface GatewayCapabilities {
  zero_downtime_reload: boolean;
  dry_run_validation: boolean;
  dynamic_api: boolean;
  tls_automatic: boolean;
  tls_custom_cert: boolean;
  tls_internal_ca: boolean;
  websocket: boolean;
  http3: boolean;
  active_config_inspection: boolean;
  native_config_export: boolean;
  metrics: boolean;
  supported_management_modes: GatewayManagementMode[];
}

/**
 * Operational connectivity status of the Gateway's local management API.
 */
export type AdminApiStatus =
  | { status: 'reachable'; endpoint: string }
  | { status: 'unreachable'; endpoint: string; reason: string }
  | { status: 'disabled' }
  | { status: 'unknown' };

/**
 * Comprehensive runtime operational status of a Gateway Provider.
 */
export interface GatewayStatus {
  is_installed: boolean;
  service_status: ServiceStatus;
  admin_api_status: AdminApiStatus;
  listening_ports: number[];
  active_routes_count: number;
  active_snapshot_id: string | null;
  mode: GatewayManagementMode;
  last_reload_epoch_s: number | null;
}

/**
 * Severity level for configuration validation diagnostics.
 */
export type DiagnosticSeverity = 'error' | 'warning' | 'info';

/**
 * Structured diagnostic item produced by candidate configuration validation.
 */
export interface ConfigDiagnostic {
  severity: DiagnosticSeverity;
  message: string;
  line: number | null;
  directive: string | null;
}

/**
 * Outcome of a Gateway candidate configuration validation.
 */
export interface ValidationOutcome {
  is_valid: boolean;
  diagnostics: string[];
  structured_diagnostics?: ConfigDiagnostic[];
}

/**
 * Outcome of applying a candidate route configuration to a Gateway Provider.
 */
export interface ApplyOutcome {
  applied: boolean;
  active_routes_count: number;
  message: string;
  snapshot_id?: string | null;
  verification_elapsed_ms?: number;
}

/**
 * Immutable snapshot of gateway route configuration used for audits and rollback.
 */
export interface GatewayConfigSnapshot {
  id: string;
  timestamp_epoch_s: number;
  routes: DomainRoute[];
  config_hash: string;
  mode: GatewayManagementMode;
}

/**
 * Outcome of rolling back gateway configuration to a previous snapshot.
 */
export interface RollbackOutcome {
  restored: boolean;
  restored_snapshot_id: string;
  restored_routes_count: number;
  message: string;
}

/**
 * Aggregated runtime diagnostics collected from the Gateway for troubleshooting.
 */
export interface GatewayDiagnostics {
  provider_info: GatewayProviderInfo;
  status: GatewayStatus;
  capabilities: GatewayCapabilities;
  diagnostics_summary: string;
  collected_at_epoch_s: number;
}

/**
 * Detailed discovery report for Caddy installation, execution, and local service state.
 */
export interface CaddyDiscoveryResult {
  provider_info: GatewayProviderInfo;
  is_installed: boolean;
  binary_path: string | null;
  version: string | null;
  found_in_path: boolean;
  candidate_paths: string[];
  service_status: ServiceStatus;
  service_name: string | null;
  process_running: boolean;
  admin_api_status: AdminApiStatus;
  listening_ports: number[];
  status: GatewayStatus;
  diagnostics: string[];
  is_bundled_binary: boolean;
  bundled_binary_path: string | null;
}

/**
 * Service management actions supported by the privileged helper.
 */
export type ServiceAction =
  'start' | 'stop' | 'restart' | 'enable' | 'disable' | 'install' | 'uninstall';

/**
 * Detailed outcome of executing a background service lifecycle action against Caddy.
 */
export interface CaddyLifecycleOutcome {
  action: ServiceAction;
  success: boolean;
  service_name: string;
  before_status: ServiceStatus;
  after_status: ServiceStatus;
  message: string;
  discovery: CaddyDiscoveryResult;
}

/**
 * Comprehensive readiness and health assessment for Caddy service lifecycle management.
 */
export interface CaddyLifecycleAssessment {
  discovery: CaddyDiscoveryResult;
  is_service_registered: boolean;
  service_name: string | null;
  recommended_action: string;
  requires_elevation: boolean;
}

/**
 * Format of the input Caddy configuration.
 */
export type CaddyConfigSourceFormat = 'caddyfile' | 'json';

/**
 * Detailed diagnostic inspection of Caddy active or candidate configuration.
 */
export interface CaddyConfigInspection {
  mode: GatewayManagementMode;
  raw_content: string | null;
  format: CaddyConfigSourceFormat;
  discovered_routes: DomainRoute[];
  unmanaged_directives: string[];
  is_valid: boolean;
  diagnostics: ConfigDiagnostic[];
}

/**
 * Preview report generated before adopting an external Caddy configuration.
 */
export interface CaddyConfigImportPreview {
  source_format: CaddyConfigSourceFormat;
  total_routes_found: number;
  imported_routes: DomainRoute[];
  preserved_directives: string[];
  unsupported_directives: string[];
  validation: ValidationOutcome;
  candidate_hash: string;
}

/**
 * Summary metadata for a persisted Gateway configuration snapshot.
 */
export interface GatewayConfigSnapshotSummary {
  id: string;
  timestamp_epoch_s: number;
  config_hash: string;
  routes_count: number;
  active_routes_count: number;
  trigger_kind: string;
  label?: string | null;
  note: string | null;
  is_active: boolean;
  has_full_state?: boolean;
}

/**
 * Redacted snapshot of a LocOps project (LOC-0070).
 */
export interface ProjectSnapshotItem {
  id: string;
  name: string;
  root_path: string | null;
  icon: string;
  icon_color: string;
  sort_order: number;
}

/**
 * Redacted snapshot of a LocOps reverse-proxy route (LOC-0070).
 */
export interface RouteSnapshotItem {
  id: string;
  project_id: string;
  domain: string;
  target_host: string;
  target_port: number;
  tls_mode: TlsMode;
  status: RouteStatus;
  websocket_support: boolean;
  custom_headers: [string, string][];
}

/**
 * Snapshot of a Domain Registry entry (LOC-0070).
 */
export interface DomainSnapshotItem {
  domain: string;
  kind: 'localhost' | 'local_tld' | 'public_fqdn';
  expected_ip: string | null;
  assigned_route_id: string | null;
  assigned_project_id: string | null;
}

/**
 * Snapshot of a route-bound system firewall rule persisted inside `ManagedStateSnapshot`.
 */
export interface RouteFirewallRuleSnapshot {
  rule_id: string;
  route_id: string;
  display_name: string;
  direction: string;
  action: string;
  protocol: string;
  port: number;
  profile: string;
  remote_ips: string[];
}

/**
 * Redacted, secret-free complete managed configuration state snapshot (LOC-0070).
 */
export interface ManagedStateSnapshot {
  schema_version: number;
  projects: ProjectSnapshotItem[];
  routes: RouteSnapshotItem[];
  domains: DomainSnapshotItem[];
  caddyfile: string;
  includes_projects_and_domains: boolean;
  route_firewall_rules?: RouteFirewallRuleSnapshot[];
}

/**
 * Complete persisted Gateway configuration snapshot including routes and rendered Caddyfile.
 */
export interface GatewayConfigSnapshotEntry {
  id: string;
  timestamp_epoch_s: number;
  config_hash: string;
  routes: ManagedRoute[];
  caddyfile_preview: string;
  trigger_kind: string;
  label?: string | null;
  note: string | null;
  is_active: boolean;
  state_snapshot?: ManagedStateSnapshot | null;
}

/**
 * Classification of structural diff entries (LOC-0070).
 */
export type DiffChangeKind = 'added' | 'removed' | 'modified';

/**
 * Single field transition within an entity diff.
 */
export interface FieldDiff {
  field: string;
  before: string;
  after: string;
}

export interface RouteDiffEntry {
  domain: string;
  change_kind: DiffChangeKind;
  before_target: string | null;
  after_target: string | null;
  before_status: RouteStatus | null;
  after_status: RouteStatus | null;
  field_changes: FieldDiff[];
}

export interface ProjectDiffEntry {
  id: string;
  name: string;
  change_kind: DiffChangeKind;
  field_changes: FieldDiff[];
}

export interface DomainDiffEntry {
  domain: string;
  change_kind: DiffChangeKind;
  field_changes: FieldDiff[];
}

export type LineDiffKind = 'context' | 'added' | 'removed';

export interface DiffLine {
  kind: LineDiffKind;
  old_line: number | null;
  new_line: number | null;
  content: string;
}

export interface DiffHunk {
  old_start: number;
  old_count: number;
  new_start: number;
  new_count: number;
  lines: DiffLine[];
}

/**
 * Complete structural and unified Caddyfile diff report between two configuration states.
 */
export interface ConfigDiffReport {
  base_label: string;
  target_label: string;
  base_hash: string;
  target_hash: string;
  base_timestamp_epoch_s: number | null;
  target_timestamp_epoch_s: number | null;
  has_changes: boolean;
  routes_added: number;
  routes_removed: number;
  routes_modified: number;
  projects_changed: number;
  domains_changed: number;
  caddyfile_lines_added: number;
  caddyfile_lines_removed: number;
  route_diffs: RouteDiffEntry[];
  project_diffs: ProjectDiffEntry[];
  domain_diffs: DomainDiffEntry[];
  caddyfile_hunks: DiffHunk[];
  unified_caddyfile_diff: string;
  includes_projects_and_domains: boolean;
  redacted_headers_count: number;
}

/**
 * Outcome of rolling back Gateway + SQLite configuration to a persisted snapshot.
 */
export interface SnapshotRollbackOutcome {
  restored: boolean;
  restored_snapshot_id: string;
  restored_timestamp_epoch_s: number;
  previous_snapshot_id: string | null;
  previous_timestamp_epoch_s: number | null;
  restored_routes_count: number;
  restored_projects_count?: number;
  active_routes_count: number;
  caddy_applied: boolean;
  firewall_restored_ports?: number[];
  firewall_warning?: string | null;
  message: string;
}

/**
 * Summary metadata for a user-saved named Gateway configuration profile.
 */
export interface SavedConfigSummary {
  id: string;
  name: string;
  description: string | null;
  source_format: CaddyConfigSourceFormat;
  config_hash: string;
  routes_count: number;
  active_routes_count: number;
  has_preserved_directives: boolean;
  is_matching_active: boolean;
  created_at_epoch_s: number;
  updated_at_epoch_s: number;
}

/**
 * Complete user-saved named Gateway configuration profile.
 */
export interface SavedConfigEntry {
  id: string;
  name: string;
  description: string | null;
  source_format: CaddyConfigSourceFormat;
  raw_content: string;
  routes: ManagedRoute[];
  preserved_directives: string[];
  config_hash: string;
  created_at_epoch_s: number;
  updated_at_epoch_s: number;
}

/**
 * Result of converting Caddy configuration text between Caddyfile and Caddy JSON formats.
 */
export interface ConfigConversionResult {
  converted_content: string;
  target_format: CaddyConfigSourceFormat;
  warnings: string[];
  has_lossy_blocks: boolean;
  used_offline_fallback: boolean;
}
