/**
 * Firewall and port management domain types (LOC-0053).
 */

export type FirewallAction = 'Allow' | 'Block';
export type RuleDirection = 'Inbound' | 'Outbound';
export type TransportProtocol = 'TCP' | 'UDP';
export type FirewallProfile = 'Private' | 'Public' | 'Domain' | 'Any';
export type GatewayPortState = 'open' | 'blocked' | 'not_configured';

export interface ExternalFirewallConflict {
  ruleName: string;
  profiles: FirewallProfile[];
  applicationPath?: string | null;
  ports: number[];
}

export interface GatewayPortsStatus {
  port80Open: boolean;
  port443Open: boolean;
  port80RuleExists: boolean;
  port443RuleExists: boolean;
  port80State: GatewayPortState;
  port443State: GatewayPortState;
  port80ExternalOpen: boolean;
  port443ExternalOpen: boolean;
  profile: FirewallProfile;
  profiles?: FirewallProfile[];
  port80LocopsAction?: FirewallAction | null;
  port443LocopsAction?: FirewallAction | null;
  externalBlockingRules?: ExternalFirewallConflict[];
  details: string;
}

export interface ManagedFirewallRule {
  ruleId: string;
  systemName: string;
  displayName: string;
  direction: RuleDirection;
  action: FirewallAction;
  protocol: TransportProtocol;
  port: number;
  profile: FirewallProfile;
  profiles?: FirewallProfile[];
  remoteIps: string[];
  enabled: boolean;
  routeId: string | null;
  routeDomain: string | null;
}

export interface DiscoveredFirewallRule {
  name: string;
  enabled: boolean;
  direction: RuleDirection;
  action: FirewallAction;
}

export interface FirewallRulesResponse {
  managedRules: ManagedFirewallRule[];
  discoveredRules: DiscoveredFirewallRule[];
}

export interface CreateFirewallRulePayload {
  ruleId: string;
  displayName: string;
  direction?: RuleDirection;
  action?: FirewallAction;
  protocol?: TransportProtocol;
  port: number;
  profile?: FirewallProfile;
  profiles?: FirewallProfile[];
  remoteIps?: string[];
  routeId?: string | null;
}
