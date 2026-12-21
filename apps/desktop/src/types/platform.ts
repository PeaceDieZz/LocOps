/**
 * Operating system platform family.
 */
export type PlatformKind = 'windows' | 'linux' | 'unsupported';

/**
 * Normalized runtime capabilities of the host operating system.
 */
export interface PlatformCapabilities {
  platform: PlatformKind;
  os_version: string;
  os_arch: string;
  has_privileged_helper: boolean;
  supports_system_services: boolean;
  supports_firewall_management: boolean;
  firewall_backend: string | null;
  supports_credential_vault: boolean;
}

/**
 * Status of a local TCP port availability probe.
 */
export type PortStatus =
  | { status: 'available' }
  | { status: 'bound'; scope: string }
  | { status: 'permission_denied' }
  | { status: 'conflict'; reason: string };

/**
 * Normalized status of a background operating system service.
 */
export type ServiceStatus = 'running' | 'stopped' | 'not_found' | 'permission_denied' | 'unknown';

/**
 * Operating system process descriptor.
 */
export interface ProcessInfo {
  pid: number;
  name: string;
  exe_path: string | null;
}
