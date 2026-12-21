import { describe, it, expect } from 'vitest';
import type {
  PlatformCapabilities,
  PlatformKind,
  PortStatus,
  ServiceStatus,
  ProcessInfo,
} from '../src/types/platform';

describe('Platform Contracts & Serialization', () => {
  it('correctly models PlatformKind values', () => {
    const windows: PlatformKind = 'windows';
    const linux: PlatformKind = 'linux';
    const unsupported: PlatformKind = 'unsupported';
    expect([windows, linux, unsupported]).toEqual(['windows', 'linux', 'unsupported']);
  });

  it('correctly models Windows PlatformCapabilities', () => {
    const caps: PlatformCapabilities = {
      platform: 'windows',
      os_version: 'Windows 11 Pro 23H2',
      os_arch: 'x86_64',
      has_privileged_helper: false,
      supports_system_services: true,
      supports_firewall_management: true,
      firewall_backend: 'netsh',
      supports_credential_vault: true,
    };

    expect(caps.platform).toBe('windows');
    expect(caps.firewall_backend).toBe('netsh');
    expect(caps.supports_system_services).toBe(true);

    const json = JSON.stringify(caps);
    const parsed = JSON.parse(json) as PlatformCapabilities;
    expect(parsed).toEqual(caps);
  });

  it('correctly models Linux PlatformCapabilities', () => {
    const caps: PlatformCapabilities = {
      platform: 'linux',
      os_version: 'Ubuntu 24.04 LTS',
      os_arch: 'x86_64',
      has_privileged_helper: true,
      supports_system_services: true,
      supports_firewall_management: true,
      firewall_backend: 'nftables',
      supports_credential_vault: true,
    };

    expect(caps.platform).toBe('linux');
    expect(caps.firewall_backend).toBe('nftables');
  });

  it('correctly validates PortStatus variants from backend', () => {
    const available: PortStatus = { status: 'available' };
    const bound: PortStatus = { status: 'bound', scope: '127.0.0.1' };
    const permDenied: PortStatus = { status: 'permission_denied' };
    const conflict: PortStatus = {
      status: 'conflict',
      reason: 'Port already in use by PID 1234',
    };

    expect(available.status).toBe('available');
    expect(bound.status).toBe('bound');
    if (bound.status === 'bound') {
      expect(bound.scope).toBe('127.0.0.1');
    }
    expect(permDenied.status).toBe('permission_denied');
    expect(conflict.status).toBe('conflict');
  });

  it('correctly models ServiceStatus states', () => {
    const states: ServiceStatus[] = [
      'running',
      'stopped',
      'not_found',
      'permission_denied',
      'unknown',
    ];

    expect(states).toContain('running');
    expect(states).toContain('stopped');
    expect(states).toHaveLength(5);
  });

  it('correctly models ProcessInfo', () => {
    const proc: ProcessInfo = {
      pid: 4567,
      name: 'caddy.exe',
      exe_path: 'C:\\tools\\caddy\\caddy.exe',
    };

    expect(proc.pid).toBe(4567);
    expect(proc.name).toBe('caddy.exe');
    expect(proc.exe_path).toBe('C:\\tools\\caddy\\caddy.exe');

    const json = JSON.stringify(proc);
    expect(JSON.parse(json)).toEqual(proc);
  });
});
