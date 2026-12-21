import type { BackendProbeResult, TlsMode } from './route';

export type DockerAvailability =
  | 'available'
  | 'cli_not_found'
  | 'daemon_not_running'
  | 'permission_denied'
  | 'unsupported_platform'
  | 'error';

export type DockerBackendKind =
  'unix_socket' | 'rootless_unix_socket' | 'cli_read_only' | 'in_memory' | 'unavailable';

export type DockerPortProtocol = 'tcp' | 'udp' | 'sctp';

export type DockerPortReachability =
  | 'loopback_reachable'
  | 'all_interfaces_reachable'
  | 'specific_host_interface'
  | 'unpublished_container_port';

export interface DockerPortBinding {
  container_port: number;
  protocol: DockerPortProtocol;
  host_ip?: string | null;
  host_port?: number | null;
  reachability: DockerPortReachability;
  suggested_host_target?: string | null;
  is_local_host_ip?: boolean;
  reachability_note_code: string;
}

export interface DockerContainerSummary {
  id: string;
  short_id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  created_at?: string | null;
  compose_project?: string | null;
  compose_service?: string | null;
  safe_labels: Record<string, string>;
  ports: DockerPortBinding[];
}

export interface DockerDiscoveryReport {
  availability: DockerAvailability;
  backend_kind: DockerBackendKind;
  engine_version?: string | null;
  security_notice_code?: string | null;
  containers: DockerContainerSummary[];
  collected_at_epoch_s: number;
  error_details?: string | null;
}

export type DockerQuickRouteReasonCode =
  | 'ready_loopback'
  | 'ready_all_interfaces'
  | 'ready_specific_interface'
  | 'ineligible_unpublished'
  | 'ineligible_non_tcp'
  | 'ineligible_invalid_target';

export interface DockerQuickRouteSuggestion {
  eligible: boolean;
  reason_code: DockerQuickRouteReasonCode;
  suggested_domain?: string | null;
  suggested_host?: string | null;
  suggested_port?: number | null;
  suggested_tls_mode: TlsMode;
  caution_code?: string | null;
  publish_example_cli?: string | null;
  publish_example_compose?: string | null;
  existing_route_id?: string | null;
  existing_route_domain?: string | null;
  probe_result?: BackendProbeResult | null;
}

export interface DockerQuickRouteRequest {
  containerName: string;
  composeService?: string | null;
  shortId: string;
  binding: DockerPortBinding;
  probeReachability?: boolean;
}
