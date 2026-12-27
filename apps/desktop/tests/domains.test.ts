import { describe, it, expect, vi, beforeEach } from 'vitest';
import type {
  DnsDiagnosticResult,
  DomainRegistryEntry,
  HostsFileInspection,
} from '../src/types/domain';

// Mock @tauri-apps/api/core
const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

import { domainService } from '../src/shared/domains/domainService.svelte';

describe('Domain Registry & DNS Diagnostics Contracts', () => {
  it('correctly models DnsDiagnosticResult', () => {
    const diag: DnsDiagnosticResult = {
      domain: 'api.localhost',
      kind: 'localhost',
      query_status: 'resolved',
      a_records: ['127.0.0.1'],
      aaaa_records: ['::1'],
      cname_records: [],
      is_loopback: true,
      matches_expected_ip: true,
      expected_ips: ['127.0.0.1', '::1'],
      hosts_file: {
        path: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
        exists: true,
        total_entries: 5,
        matching_entries: [],
      },
      issues: [
        {
          kind: 'rfc6761_loopback_ready',
          severity: 'info',
          message: 'RFC 6761 special-use loopback domain',
          remediation_hint: 'No hosts file modifications required',
        },
      ],
      latency_ms: 8,
      checked_at_epoch_s: 1700000000,
    };

    expect(diag.domain).toBe('api.localhost');
    expect(diag.kind).toBe('localhost');
    expect(diag.is_loopback).toBe(true);
    expect(diag.issues[0]?.severity).toBe('info');

    const json = JSON.stringify(diag);
    const parsed = JSON.parse(json) as DnsDiagnosticResult;
    expect(parsed).toEqual(diag);
  });

  it('correctly models DomainRegistryEntry', () => {
    const entry: DomainRegistryEntry = {
      domain: 'dashboard.test',
      kind: 'local_tld',
      expected_ip: '127.0.0.1',
      assigned_route_id: 'route-123',
      assigned_project_id: 'project-456',
      notes: 'Local dev portal',
      created_at_epoch_s: 1700000000,
      last_diagnostic: null,
    };

    expect(entry.domain).toBe('dashboard.test');
    expect(entry.kind).toBe('local_tld');
    expect(entry.notes).toBe('Local dev portal');
  });
});

describe('DomainService Reactive Operations', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('loads domains and populates persistent diagnostics cache', async () => {
    const mockEntries: DomainRegistryEntry[] = [
      {
        domain: 'app.localhost',
        kind: 'localhost',
        expected_ip: '127.0.0.1',
        assigned_route_id: null,
        assigned_project_id: null,
        notes: null,
        created_at_epoch_s: 1700000000,
        last_diagnostic: {
          domain: 'app.localhost',
          kind: 'localhost',
          query_status: 'resolved',
          a_records: ['127.0.0.1'],
          aaaa_records: [],
          cname_records: [],
          is_loopback: true,
          matches_expected_ip: true,
          expected_ips: ['127.0.0.1'],
          hosts_file: {
            path: '/etc/hosts',
            exists: true,
            total_entries: 2,
            matching_entries: [],
          },
          issues: [],
          latency_ms: 5,
          checked_at_epoch_s: 1700000000,
        },
      },
    ];

    mockInvoke.mockResolvedValueOnce(mockEntries);

    const result = await domainService.loadDomains();
    expect(mockInvoke).toHaveBeenCalledWith('domain_registry_list');
    expect(result.length).toBe(1);
    expect(domainService.domains.length).toBe(1);

    const cached = domainService.getCachedDiagnostic('app.localhost');
    expect(cached).toBeDefined();
    expect(cached?.domain).toBe('app.localhost');
    expect(cached?.is_loopback).toBe(true);
  });

  it('runs diagnostics on a domain and caches the result', async () => {
    const mockDiag: DnsDiagnosticResult = {
      domain: 'svc.test',
      kind: 'local_tld',
      query_status: 'resolved',
      a_records: ['127.0.0.1'],
      aaaa_records: [],
      cname_records: [],
      is_loopback: true,
      matches_expected_ip: true,
      expected_ips: ['127.0.0.1'],
      hosts_file: {
        path: '/etc/hosts',
        exists: true,
        total_entries: 1,
        matching_entries: [{ ip: '127.0.0.1', hostname: 'svc.test', line_number: 1 }],
      },
      issues: [],
      latency_ms: 12,
      checked_at_epoch_s: 1700000050,
    };

    mockInvoke.mockResolvedValueOnce(mockDiag);

    const diag = await domainService.diagnoseDomain('svc.test');
    expect(mockInvoke).toHaveBeenCalledWith('domain_diagnose', {
      domain: 'svc.test',
      customExpectedIp: null,
    });
    expect(diag.domain).toBe('svc.test');
    expect(domainService.getCachedDiagnostic('svc.test')).toEqual(mockDiag);
  });

  it('inspects hosts file directly', async () => {
    const mockHosts: HostsFileInspection = {
      path: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
      exists: true,
      total_entries: 3,
      matching_entries: [{ ip: '127.0.0.1', hostname: 'myhost.test', line_number: 10 }],
    };

    mockInvoke.mockResolvedValueOnce(mockHosts);

    const res = await domainService.inspectHostsFile('myhost.test');
    expect(mockInvoke).toHaveBeenCalledWith('domain_inspect_hosts_file', {
      domain: 'myhost.test',
    });
    expect(res.matching_entries.length).toBe(1);
  });

  it('refreshes only active routes missing or stale in cache unless forced', async () => {
    const freshEpoch = Math.floor(Date.now() / 1000);
    domainService.diagnosticsCache = {
      'fresh.localhost': {
        domain: 'fresh.localhost',
        kind: 'localhost',
        query_status: 'resolved',
        a_records: ['127.0.0.1'],
        aaaa_records: [],
        cname_records: [],
        is_loopback: true,
        matches_expected_ip: true,
        expected_ips: ['127.0.0.1'],
        hosts_file: { path: '/etc/hosts', exists: true, total_entries: 0, matching_entries: [] },
        issues: [],
        latency_ms: 1,
        checked_at_epoch_s: freshEpoch,
      },
    };

    mockInvoke.mockImplementation(async (_cmd: string, args: { domain: string }) => ({
      domain: args.domain,
      kind: 'public_fqdn',
      query_status: 'resolved',
      system_ips: ['198.18.1.159'],
      a_records: ['95.27.15.120'],
      aaaa_records: [],
      cname_records: [],
      public_dns_via_doh: true,
      is_loopback: false,
      matches_expected_ip: true,
      expected_ips: [],
      hosts_file: { path: '/etc/hosts', exists: true, total_entries: 0, matching_entries: [] },
      issues: [],
      latency_ms: 14,
      checked_at_epoch_s: freshEpoch,
    }));

    await domainService.refreshRouteDiagnostics([
      { domain: 'fresh.localhost', status: 'Active', target: { host: '127.0.0.1', port: 3000 } },
      { domain: 'inactive.test', status: 'Inactive', target: { host: '127.0.0.1', port: 3001 } },
      { domain: 'borg.webdevs.fun', status: 'Active', target: { host: '127.0.0.1', port: 8188 } },
    ]);

    expect(mockInvoke).toHaveBeenCalledTimes(1);
    expect(mockInvoke).toHaveBeenCalledWith('domain_diagnose', {
      domain: 'borg.webdevs.fun',
      customExpectedIp: null,
      targetHost: '127.0.0.1',
      targetPort: 8188,
    });
    expect(domainService.getCachedDiagnostic('borg.webdevs.fun')?.public_dns_via_doh).toBe(true);
    expect(domainService.isBatchRefreshing).toBe(false);
  });

  it('validates local TLDs eligible for managed hosts entries strictly', async () => {
    const { isEligibleForManagedHosts } = await import('../src/types/domain');
    expect(isEligibleForManagedHosts('app.test')).toBe(true);
    expect(isEligibleForManagedHosts('api.internal')).toBe(true);
    expect(isEligibleForManagedHosts('my-app.local')).toBe(true);
    expect(isEligibleForManagedHosts('nas.lan')).toBe(true);
    expect(isEligibleForManagedHosts('svc.home.arpa')).toBe(true);

    for (const rejected of [
      'localhost',
      'app.localhost',
      'example.com',
      '127.0.0.1',
      'app.test.',
      'my_app.test',
      'https://app.test',
      '*.app.test',
      '',
    ]) {
      expect(isEligibleForManagedHosts(rejected)).toBe(false);
    }
  });
});
