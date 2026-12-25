import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import type {
  CreateFirewallRulePayload,
  DiscoveredFirewallRule,
  FirewallAction,
  FirewallProfile,
  FirewallRulesResponse,
  GatewayPortsStatus,
  ManagedFirewallRule,
} from '../../types/firewall';

export const CONCRETE_FIREWALL_PROFILES: FirewallProfile[] = ['Private', 'Public', 'Domain'];

export function normalizeFirewallProfiles(
  profiles?: readonly FirewallProfile[] | null,
  legacy?: FirewallProfile | null
): FirewallProfile[] {
  const result: FirewallProfile[] = [];
  const pushUnique = (p: FirewallProfile) => {
    if (p === 'Any') {
      for (const c of CONCRETE_FIREWALL_PROFILES) {
        if (!result.includes(c)) result.push(c);
      }
      return;
    }
    if (!result.includes(p)) result.push(p);
  };

  if (profiles && profiles.length > 0) {
    for (const p of profiles) pushUnique(p);
  } else if (legacy) {
    pushUnique(legacy);
  }

  if (result.length === 0) {
    return ['Private'];
  }

  return CONCRETE_FIREWALL_PROFILES.filter((p) => result.includes(p));
}

export function toggleFirewallProfile(
  current: readonly FirewallProfile[],
  target: FirewallProfile
): FirewallProfile[] {
  if (target === 'Any') {
    return [...CONCRETE_FIREWALL_PROFILES];
  }
  const normalized = normalizeFirewallProfiles(current);
  if (normalized.includes(target)) {
    if (normalized.length <= 1) {
      return normalized;
    }
    return normalized.filter((p) => p !== target);
  }
  return normalizeFirewallProfiles([...normalized, target]);
}

export function toLegacyFirewallProfile(profiles: readonly FirewallProfile[]): FirewallProfile {
  const normalized = normalizeFirewallProfiles(profiles);
  if (normalized.length === CONCRETE_FIREWALL_PROFILES.length) {
    return 'Any';
  }
  return normalized[0] ?? 'Private';
}

export function areProfileSetsEqual(
  a: readonly FirewallProfile[],
  b: readonly FirewallProfile[]
): boolean {
  const na = normalizeFirewallProfiles(a);
  const nb = normalizeFirewallProfiles(b);
  return na.length === nb.length && na.every((item, idx) => item === nb[idx]);
}

class FirewallService {
  managedRules = $state<ManagedFirewallRule[]>([]);
  discoveredRules = $state<DiscoveredFirewallRule[]>([]);
  gatewayPorts = $state<GatewayPortsStatus>({
    port80Open: false,
    port443Open: false,
    port80RuleExists: false,
    port443RuleExists: false,
    port80State: 'not_configured',
    port443State: 'not_configured',
    port80ExternalOpen: false,
    port443ExternalOpen: false,
    profile: 'Private',
    profiles: ['Private'],
    port80LocopsAction: null,
    port443LocopsAction: null,
    externalBlockingRules: [],
    details: '',
  });
  isLoading = $state(false);
  error = $state<string | null>(null);
  private initialized = false;
  private initPromise: Promise<void> | null = null;

  async init(force = false): Promise<void> {
    if (this.initialized && !force) return;
    if (this.initPromise && !force) return this.initPromise;
    this.initialized = true;
    this.initPromise = this.refresh().finally(() => {
      this.initPromise = null;
    });
    await this.initPromise;
  }

  async refresh(): Promise<void> {
    this.isLoading = true;
    try {
      const [ports, rules] = await Promise.all([
        invoke<GatewayPortsStatus>('firewall_get_gateway_ports_status'),
        invoke<FirewallRulesResponse>('firewall_list_rules'),
      ]);
      this.gatewayPorts = ports;
      this.managedRules = rules.managedRules;
      this.discoveredRules = rules.discoveredRules;
      this.error = null;
    } catch (err: unknown) {
      this.error = formatAppError(err);
    } finally {
      this.isLoading = false;
    }
  }

  async openGatewayPorts(
    profileOrProfiles?: FirewallProfile | FirewallProfile[]
  ): Promise<GatewayPortsStatus> {
    this.isLoading = true;
    try {
      const payload = Array.isArray(profileOrProfiles)
        ? {
            profile: toLegacyFirewallProfile(profileOrProfiles),
            profiles: normalizeFirewallProfiles(profileOrProfiles),
          }
        : {
            profile: profileOrProfiles ?? null,
          };
      const status = await invoke<GatewayPortsStatus>('firewall_open_gateway_ports', payload);
      this.gatewayPorts = status;
      await this.refresh();
      return status;
    } finally {
      this.isLoading = false;
    }
  }

  async openOsFirewallConsole(): Promise<void> {
    await invoke<void>('firewall_open_os_console');
  }

  async closeGatewayPorts(): Promise<GatewayPortsStatus> {
    this.isLoading = true;
    try {
      const status = await invoke<GatewayPortsStatus>('firewall_close_gateway_ports');
      this.gatewayPorts = status;
      await this.refresh();
      return status;
    } finally {
      this.isLoading = false;
    }
  }

  private async refreshGatewayPortsOnly(): Promise<void> {
    try {
      const ports = await invoke<GatewayPortsStatus>('firewall_get_gateway_ports_status');
      if (ports && typeof ports === 'object' && 'port80Open' in ports) {
        this.gatewayPorts = ports;
      }
    } catch {
      // ignore background status refresh errors in unit-mocked or transitional states
    }
  }

  async toggleRuleAction(ruleId: string, targetAction: FirewallAction): Promise<FirewallAction> {
    const outcome = await invoke<FirewallAction>('firewall_toggle_action', {
      ruleId,
      action: targetAction,
    });
    const rule = this.managedRules.find((r) => r.ruleId === ruleId);
    if (rule) {
      rule.action = outcome;
    }
    await this.refreshGatewayPortsOnly();
    return outcome;
  }

  async applyRule(payload: CreateFirewallRulePayload): Promise<ManagedFirewallRule> {
    const result = await invoke<ManagedFirewallRule>('firewall_apply_rule', { payload });
    await this.refresh();
    return result;
  }

  async deleteRule(ruleId: string): Promise<boolean> {
    const deleted = await invoke<boolean>('firewall_remove_rule', { ruleId });
    if (deleted) {
      this.managedRules = this.managedRules.filter((r) => r.ruleId !== ruleId);
      await this.refreshGatewayPortsOnly();
    }
    return deleted;
  }

  async checkPortStatus(port: number): Promise<boolean> {
    return invoke<boolean>('firewall_check_port_status', { port });
  }
}

export const firewallService = new FirewallService();
