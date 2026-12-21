import { describe, it, expect, vi, beforeEach } from 'vitest';
import type {
  CreateFirewallRulePayload,
  DiscoveredFirewallRule,
  FirewallRulesResponse,
  GatewayPortsStatus,
  ManagedFirewallRule,
} from '../src/types/firewall';

// Mock @tauri-apps/api/core
const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

import {
  areProfileSetsEqual,
  firewallService,
  normalizeFirewallProfiles,
  toLegacyFirewallProfile,
  toggleFirewallProfile,
} from '../src/shared/firewall/firewallService.svelte';

describe('Firewall Contracts & Types', () => {
  it('correctly models GatewayPortsStatus with 3-state semantics', () => {
    const status: GatewayPortsStatus = {
      port80Open: true,
      port443Open: false,
      port80RuleExists: true,
      port443RuleExists: false,
      port80State: 'open',
      port443State: 'blocked',
      port80ExternalOpen: false,
      port443ExternalOpen: false,
      profile: 'Private',
      details: 'Port 80 is open, 443 is blocked',
    };
    expect(status.port80Open).toBe(true);
    expect(status.port443Open).toBe(false);
    expect(status.port80State).toBe('open');
    expect(status.port443State).toBe('blocked');
    expect(status.profile).toBe('Private');
    expect(status.details).toContain('Port 80');
  });

  it('correctly models ManagedFirewallRule including systemName and profile', () => {
    const rule: ManagedFirewallRule = {
      ruleId: 'route-test-8080',
      systemName: 'LocOps: route-test-8080',
      displayName: 'Route api.local:8080',
      direction: 'Inbound',
      action: 'Allow',
      protocol: 'TCP',
      port: 8080,
      profile: 'Private',
      remoteIps: ['192.168.1.0/24'],
      enabled: true,
      routeId: 'route-123',
      routeDomain: 'api.local',
    };

    expect(rule.ruleId).toBe('route-test-8080');
    expect(rule.systemName).toBe('LocOps: route-test-8080');
    expect(rule.profile).toBe('Private');
    expect(rule.port).toBe(8080);
    expect(rule.action).toBe('Allow');
    expect(rule.remoteIps).toHaveLength(1);
    expect(rule.routeDomain).toBe('api.local');
  });

  it('correctly models DiscoveredFirewallRule', () => {
    const osRule: DiscoveredFirewallRule = {
      name: 'LocOps Caddy Gateway HTTP',
      direction: 'Inbound',
      action: 'Allow',
      enabled: true,
    };

    expect(osRule.name).toContain('LocOps');
    expect(osRule.enabled).toBe(true);
  });
});

describe('FirewallService State Management', () => {
  const dummyManaged: ManagedFirewallRule = {
    ruleId: 'port-8080-tcp',
    systemName: 'LocOps: port-8080-tcp',
    displayName: 'Custom API Port',
    direction: 'Inbound',
    action: 'Allow',
    protocol: 'TCP',
    port: 8080,
    profile: 'Private',
    remoteIps: [],
    enabled: true,
    routeId: null,
    routeDomain: null,
  };

  const dummyDiscovered: DiscoveredFirewallRule = {
    name: 'LocOps: port-8080-tcp',
    direction: 'Inbound',
    action: 'Allow',
    enabled: true,
  };

  const dummyRulesResponse: FirewallRulesResponse = {
    managedRules: [dummyManaged],
    discoveredRules: [dummyDiscovered],
  };

  const dummyGwStatus: GatewayPortsStatus = {
    port80Open: true,
    port443Open: true,
    port80RuleExists: true,
    port443RuleExists: true,
    port80State: 'open',
    port443State: 'open',
    port80ExternalOpen: false,
    port443ExternalOpen: false,
    profile: 'Private',
    details: 'Both HTTP and HTTPS ports open',
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('loads rules and gateway ports on refresh/init', async () => {
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === 'firewall_list_rules') {
        return Promise.resolve(dummyRulesResponse);
      }
      if (cmd === 'firewall_get_gateway_ports_status') {
        return Promise.resolve(dummyGwStatus);
      }
      return Promise.reject(new Error(`Unknown command ${cmd}`));
    });

    await firewallService.refresh();

    expect(mockInvoke).toHaveBeenCalledWith('firewall_list_rules');
    expect(mockInvoke).toHaveBeenCalledWith('firewall_get_gateway_ports_status');
    expect(firewallService.managedRules).toHaveLength(1);
    expect(firewallService.managedRules[0]?.port).toBe(8080);
    expect(firewallService.discoveredRules).toHaveLength(1);
    expect(firewallService.gatewayPorts.port80Open).toBe(true);
    expect(firewallService.gatewayPorts.port443Open).toBe(true);
    expect(firewallService.gatewayPorts.port80State).toBe('open');
  });

  it('opens gateway ports with explicit profile and closes gateway ports', async () => {
    let currentStatus: GatewayPortsStatus = {
      port80Open: false,
      port443Open: false,
      port80RuleExists: false,
      port443RuleExists: false,
      port80State: 'not_configured',
      port443State: 'not_configured',
      port80ExternalOpen: false,
      port443ExternalOpen: false,
      profile: 'Private',
      details: 'Closed',
    };

    mockInvoke.mockImplementation((cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'firewall_open_gateway_ports') {
        currentStatus = {
          ...currentStatus,
          port80Open: true,
          port443Open: true,
          port80RuleExists: true,
          port443RuleExists: true,
          port80State: 'open',
          port443State: 'open',
          profile: (args?.profile as GatewayPortsStatus['profile']) ?? 'Private',
        };
        return Promise.resolve(currentStatus);
      }
      if (cmd === 'firewall_close_gateway_ports') {
        currentStatus = {
          ...currentStatus,
          port80Open: false,
          port443Open: false,
          port80State: 'blocked',
          port443State: 'blocked',
        };
        return Promise.resolve(currentStatus);
      }
      if (cmd === 'firewall_get_gateway_ports_status') {
        return Promise.resolve(currentStatus);
      }
      if (cmd === 'firewall_list_rules') {
        return Promise.resolve(dummyRulesResponse);
      }
      return Promise.resolve();
    });

    await firewallService.openGatewayPorts('Public');
    expect(mockInvoke).toHaveBeenCalledWith('firewall_open_gateway_ports', {
      profile: 'Public',
    });
    expect(firewallService.gatewayPorts.port80Open).toBe(true);
    expect(firewallService.gatewayPorts.port443Open).toBe(true);
    expect(firewallService.gatewayPorts.profile).toBe('Public');

    await firewallService.closeGatewayPorts();
    expect(firewallService.gatewayPorts.port80Open).toBe(false);
    expect(firewallService.gatewayPorts.port443Open).toBe(false);
    expect(firewallService.gatewayPorts.port80State).toBe('blocked');
  });

  it('toggles rule action between Allow and Block', async () => {
    mockInvoke.mockResolvedValue('Block');

    const outcome = await firewallService.toggleRuleAction('port-8080-tcp', 'Block');
    expect(outcome).toBe('Block');
    expect(mockInvoke).toHaveBeenCalledWith('firewall_toggle_action', {
      ruleId: 'port-8080-tcp',
      action: 'Block',
    });

    const rule = firewallService.managedRules.find((r) => r.ruleId === 'port-8080-tcp');
    expect(rule?.action).toBe('Block');
  });

  it('applies new rule and updates local state', async () => {
    const payload: CreateFirewallRulePayload = {
      ruleId: 'port-9090-tcp',
      displayName: 'Dev Server Port',
      direction: 'Inbound',
      action: 'Allow',
      protocol: 'TCP',
      port: 9090,
      profile: 'Domain',
      remoteIps: ['127.0.0.1'],
      routeId: null,
    };

    const savedRule: ManagedFirewallRule = {
      ...payload,
      systemName: 'LocOps: port-9090-tcp',
      direction: payload.direction ?? 'Inbound',
      action: payload.action ?? 'Allow',
      protocol: payload.protocol ?? 'TCP',
      profile: payload.profile ?? 'Domain',
      remoteIps: payload.remoteIps ?? [],
      enabled: true,
      routeId: payload.routeId ?? null,
      routeDomain: null,
    };

    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === 'firewall_apply_rule') {
        return Promise.resolve(savedRule);
      }
      if (cmd === 'firewall_get_gateway_ports_status') {
        return Promise.resolve(dummyGwStatus);
      }
      if (cmd === 'firewall_list_rules') {
        return Promise.resolve({
          managedRules: [dummyManaged, savedRule],
          discoveredRules: [dummyDiscovered],
        });
      }
      return Promise.resolve();
    });

    const saved = await firewallService.applyRule(payload);
    expect(saved.ruleId).toBe('port-9090-tcp');
    expect(saved.port).toBe(9090);
    expect(saved.profile).toBe('Domain');

    const found = firewallService.managedRules.find((r) => r.ruleId === 'port-9090-tcp');
    expect(found).toBeDefined();
    expect(found?.remoteIps).toContain('127.0.0.1');
  });

  it('deletes rule and removes it from local state', async () => {
    mockInvoke.mockResolvedValue(true);

    const deleted = await firewallService.deleteRule('port-9090-tcp');
    expect(deleted).toBe(true);
    expect(mockInvoke).toHaveBeenCalledWith('firewall_remove_rule', {
      ruleId: 'port-9090-tcp',
    });

    const found = firewallService.managedRules.find((r) => r.ruleId === 'port-9090-tcp');
    expect(found).toBeUndefined();
  });

  it('checks port status via IPC', async () => {
    mockInvoke.mockResolvedValue(true);

    const isOpen = await firewallService.checkPortStatus(8080);
    expect(mockInvoke).toHaveBeenCalledWith('firewall_check_port_status', { port: 8080 });
    expect(isOpen).toBe(true);
  });

  it('normalizes and toggles multi-profile firewall sets cleanly', () => {
    expect(normalizeFirewallProfiles(['Public', 'Private'])).toEqual(['Private', 'Public']);
    expect(normalizeFirewallProfiles(undefined, 'Any')).toEqual(['Private', 'Public', 'Domain']);
    expect(toggleFirewallProfile(['Private'], 'Public')).toEqual(['Private', 'Public']);
    expect(toggleFirewallProfile(['Private'], 'Private')).toEqual(['Private']);
    expect(toggleFirewallProfile(['Private', 'Public'], 'Any')).toEqual([
      'Private',
      'Public',
      'Domain',
    ]);
    expect(toLegacyFirewallProfile(['Private', 'Public', 'Domain'])).toBe('Any');
    expect(areProfileSetsEqual(['Public', 'Private'], ['Private', 'Public'])).toBe(true);
  });

  it('opens gateway ports with multiple concrete profiles and opens OS firewall console', async () => {
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === 'firewall_open_gateway_ports') {
        return Promise.resolve({
          ...dummyGwStatus,
          profile: 'Private',
          profiles: ['Private', 'Public'],
        });
      }
      if (cmd === 'firewall_list_rules') {
        return Promise.resolve(dummyRulesResponse);
      }
      if (cmd === 'firewall_get_gateway_ports_status') {
        return Promise.resolve({
          ...dummyGwStatus,
          profile: 'Private',
          profiles: ['Private', 'Public'],
        });
      }
      return Promise.resolve();
    });

    await firewallService.openGatewayPorts(['Public', 'Private']);
    expect(mockInvoke).toHaveBeenCalledWith('firewall_open_gateway_ports', {
      profile: 'Private',
      profiles: ['Private', 'Public'],
    });
    expect(firewallService.gatewayPorts.profiles).toEqual(['Private', 'Public']);

    await firewallService.openOsFirewallConsole();
    expect(mockInvoke).toHaveBeenCalledWith('firewall_open_os_console');
  });
});
