import { beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import {
  buildFallbackPublishSnippets,
  dockerService,
  filterDockerContainers,
  findMatchingRouteForBinding,
  getDockerPortIneligibilityCode,
  isBindingQuickRouteEligible,
  resolveProbeHostPort,
  safeDockerMetadataEntries,
} from '../src/shared/docker/dockerService.svelte';
import { enUS } from '../src/shared/i18n/locales/en-US';
import type {
  DockerAvailability,
  DockerDiscoveryReport,
  DockerQuickRouteSuggestion,
} from '../src/types/docker';
import type { Route } from '../src/types/route';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

function sampleDiscoveryReport(): DockerDiscoveryReport {
  return {
    availability: 'available',
    backend_kind: 'cli_read_only',
    engine_version: '27.3.1',
    security_notice_code: null,
    collected_at_epoch_s: 1_700_000_000,
    error_details: null,
    containers: [
      {
        id: 'abcdef1234567890',
        short_id: 'abcdef123456',
        name: 'api-service',
        image: 'node:22-alpine',
        state: 'running',
        status: 'Up 15 minutes',
        created_at: null,
        compose_project: 'demo',
        compose_service: 'api',
        safe_labels: {
          'com.docker.compose.project': 'demo',
          'com.docker.compose.service': 'api',
        },
        ports: [
          {
            container_port: 3000,
            protocol: 'tcp',
            host_ip: '127.0.0.1',
            host_port: 3000,
            reachability: 'loopback_reachable',
            suggested_host_target: '127.0.0.1:3000',
            reachability_note_code: 'loopback_published',
          },
          {
            container_port: 9229,
            protocol: 'tcp',
            host_ip: null,
            host_port: null,
            reachability: 'unpublished_container_port',
            suggested_host_target: null,
            reachability_note_code: 'unpublished_container_port',
          },
        ],
      },
    ],
  };
}

describe('Read-Only Docker Discovery Contracts & Service (LOC-0061)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    dockerService.clear();
  });

  it('invokes docker_discover_containers and populates report cleanly', async () => {
    vi.mocked(invoke).mockResolvedValueOnce(sampleDiscoveryReport());

    const res = await dockerService.discover();
    expect(res.availability).toBe('available');
    expect(res.containers).toHaveLength(1);
    expect(dockerService.report?.containers[0]?.name).toBe('api-service');
    expect(dockerService.isLoading).toBe(false);
    expect(dockerService.error).toBeNull();
    expect(invoke).toHaveBeenCalledWith('docker_discover_containers');
  });

  it('runs one-shot startup init idempotently without duplicate IPC calls', async () => {
    vi.mocked(invoke).mockResolvedValueOnce(sampleDiscoveryReport());

    await dockerService.init();
    await dockerService.init();
    expect(invoke).toHaveBeenCalledTimes(1);
    expect(dockerService.report?.containers).toHaveLength(1);
  });

  it('probes published port reachability and handles errors cleanly', async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      target: { host: '127.0.0.1', port: 3000 },
      is_reachable: true,
      latency_ms: 2,
      message: 'ok',
    });

    const probe = await dockerService.probePublishedPort('127.0.0.1', 3000);
    expect(probe.is_reachable).toBe(true);
    expect(dockerService.portProbes['127.0.0.1:3000']?.is_reachable).toBe(true);
    expect(dockerService.probingKey).toBeNull();

    const errPayload = {
      code: 'VALIDATION_FAILED',
      category: 'validation',
      messageKey: 'errors.validationFailed',
      message: 'Bad target',
      retryable: false,
    };

    vi.mocked(invoke).mockRejectedValueOnce(errPayload);
    await expect(dockerService.probePublishedPort('169.254.169.254', 80)).rejects.toBeDefined();
    expect(dockerService.probingKey).toBeNull();
    expect(dockerService.portProbes['169.254.169.254:80']).toBeUndefined();
    expect(dockerService.error).toBeNull();

    vi.mocked(invoke).mockRejectedValueOnce(errPayload);
    await expect(dockerService.discover()).rejects.toBeDefined();
    expect(dockerService.isLoading).toBe(false);
    expect(dockerService.error).toBeTruthy();
  });

  it('filters containers across name, image, compose tags, ports, and trims whitespace', () => {
    const containers = sampleDiscoveryReport().containers;
    expect(filterDockerContainers(containers, '   ')).toHaveLength(1);
    expect(filterDockerContainers(containers, '  api  ')).toHaveLength(1);
    expect(filterDockerContainers(containers, 'node:22')).toHaveLength(1);
    expect(filterDockerContainers(containers, '9229')).toHaveLength(1);
    expect(filterDockerContainers(containers, 'demo')).toHaveLength(1);
    expect(filterDockerContainers(containers, 'nonexistent')).toHaveLength(0);
  });

  it('resolves probe target for published ports and filters compose tags from metadata', () => {
    const container = sampleDiscoveryReport().containers[0]!;
    expect(resolveProbeHostPort(container.ports[0]!)).toEqual({ host: '127.0.0.1', port: 3000 });
    expect(resolveProbeHostPort(container.ports[1]!)).toBeNull();
    expect(
      resolveProbeHostPort({
        container_port: 80,
        protocol: 'tcp',
        host_ip: '::',
        host_port: 8080,
        reachability: 'all_interfaces_reachable',
        suggested_host_target: '127.0.0.1:8080',
        reachability_note_code: 'all_interfaces_published',
      })
    ).toEqual({ host: '127.0.0.1', port: 8080 });
    expect(
      resolveProbeHostPort({
        container_port: 443,
        protocol: 'tcp',
        host_ip: '192.168.1.25',
        host_port: 8443,
        reachability: 'specific_host_interface',
        suggested_host_target: '192.168.1.25:8443',
        reachability_note_code: 'specific_interface_published',
      })
    ).toEqual({ host: '192.168.1.25', port: 8443 });

    const v6Loopback = {
      container_port: 80,
      protocol: 'tcp' as const,
      host_ip: '[::1]',
      host_port: 8081,
      reachability: 'loopback_reachable' as const,
      suggested_host_target: '[::1]:8081',
      reachability_note_code: 'loopback_published',
    };
    const localhostBinding = {
      container_port: 80,
      protocol: 'tcp' as const,
      host_ip: 'localhost',
      host_port: 3000,
      reachability: 'loopback_reachable' as const,
      suggested_host_target: '127.0.0.1:3000',
      reachability_note_code: 'loopback_published',
    };

    expect(resolveProbeHostPort(v6Loopback)).toEqual({ host: '::1', port: 8081 });
    expect(resolveProbeHostPort(localhostBinding)).toEqual({ host: '127.0.0.1', port: 3000 });
    expect(safeDockerMetadataEntries(container)).toEqual([]);
  });

  it('provides full en-US translations for all Docker availability states and nav item', () => {
    expect(enUS['nav.docker']).toBeTruthy();
    const states: DockerAvailability[] = [
      'cli_not_found',
      'daemon_not_running',
      'permission_denied',
      'unsupported_platform',
      'error',
    ];
    for (const st of states) {
      expect(enUS[`docker.state.${st}.title`]).toBeTruthy();
      expect(enUS[`docker.state.${st}.desc`]).toBeTruthy();
    }
    expect(enUS['docker.quickRoute.createBtn']).toBeTruthy();
    expect(enUS['docker.quickRoute.openRouteBtn']).toBeTruthy();
    expect(enUS['docker.quickRoute.whyUnavailableBtn']).toBeTruthy();
    expect(enUS['docker.quickRoute.reason.ineligible_unpublished.title']).toBeTruthy();
    expect(enUS['docker.quickRoute.reason.ineligible_non_tcp.title']).toBeTruthy();
    expect(enUS['docker.quickRoute.reason.ineligible_invalid_target.title']).toBeTruthy();
  });

  it('prepares quick route suggestion via IPC and caches probe result cleanly', async () => {
    const binding = sampleDiscoveryReport().containers[0]!.ports[0]!;
    const mockSuggestion: DockerQuickRouteSuggestion = {
      eligible: true,
      reason_code: 'ready_loopback',
      suggested_domain: 'api.localhost',
      suggested_host: '127.0.0.1',
      suggested_port: 3000,
      suggested_tls_mode: 'InternalCa',
      probe_result: {
        target: { host: '127.0.0.1', port: 3000 },
        is_reachable: true,
        latency_ms: 4,
        message: 'online',
      },
    };
    vi.mocked(invoke).mockResolvedValueOnce(mockSuggestion);

    const res = await dockerService.suggestQuickRoute({
      containerName: 'api-service',
      composeService: 'api',
      shortId: 'abcdef123456',
      binding,
      probeReachability: true,
    });

    expect(res.eligible).toBe(true);
    expect(res.suggested_domain).toBe('api.localhost');
    expect(dockerService.portProbes['127.0.0.1:3000']?.is_reachable).toBe(true);
    expect(dockerService.suggestingKey).toBeNull();
    expect(invoke).toHaveBeenCalledWith('docker_suggest_quick_route', {
      request: {
        containerName: 'api-service',
        composeService: 'api',
        shortId: 'abcdef123456',
        binding,
        probeReachability: true,
      },
    });

    vi.mocked(invoke).mockResolvedValueOnce({
      eligible: false,
      reason_code: 'ineligible_unpublished',
      suggested_tls_mode: 'InternalCa',
      publish_example_cli: '-p 127.0.0.1:9229:9229',
      publish_example_compose: '127.0.0.1:9229:9229',
    });
    const prevProbesCount = Object.keys(dockerService.portProbes).length;
    const ineligibleRes = await dockerService.suggestQuickRoute({
      containerName: 'api-service',
      composeService: 'api',
      shortId: 'abcdef123456',
      binding: sampleDiscoveryReport().containers[0]!.ports[1]!,
    });
    expect(ineligibleRes.eligible).toBe(false);
    expect(Object.keys(dockerService.portProbes)).toHaveLength(prevProbesCount);
    expect(dockerService.suggestingKey).toBeNull();

    vi.mocked(invoke).mockRejectedValueOnce(new Error('ipc error'));
    await expect(
      dockerService.suggestQuickRoute({
        containerName: 'api-service',
        composeService: 'api',
        shortId: 'abcdef123456',
        binding,
      })
    ).rejects.toThrow('ipc error');
    expect(dockerService.suggestingKey).toBeNull();
  });

  it('classifies quick-route eligibility, matches existing routes, and builds publish snippets', () => {
    const container = sampleDiscoveryReport().containers[0]!;
    const tcpLoopback = container.ports[0]!;
    const unpublished = container.ports[1]!;
    const udpPort = {
      container_port: 53,
      protocol: 'udp' as const,
      host_ip: '127.0.0.1',
      host_port: 5353,
      reachability: 'loopback_reachable' as const,
      suggested_host_target: '127.0.0.1:5353',
      reachability_note_code: 'loopback_published',
    };
    const invalidTarget = {
      container_port: 80,
      protocol: 'tcp' as const,
      host_ip: 'bad-ip',
      host_port: 8080,
      reachability: 'specific_host_interface' as const,
      suggested_host_target: null,
      reachability_note_code: 'specific_interface_published',
    };
    const wildcardV6 = {
      container_port: 80,
      protocol: 'tcp' as const,
      host_ip: '::',
      host_port: 8080,
      reachability: 'all_interfaces_reachable' as const,
      suggested_host_target: '127.0.0.1:8080',
      reachability_note_code: 'all_interfaces_published',
    };

    expect(isBindingQuickRouteEligible(tcpLoopback)).toBe(true);
    expect(isBindingQuickRouteEligible(unpublished)).toBe(false);
    expect(isBindingQuickRouteEligible(udpPort)).toBe(false);
    expect(isBindingQuickRouteEligible(invalidTarget)).toBe(false);

    expect(getDockerPortIneligibilityCode(tcpLoopback)).toBeNull();
    expect(getDockerPortIneligibilityCode(unpublished)).toBe('unpublished');
    expect(getDockerPortIneligibilityCode(udpPort)).toBe('non_tcp');
    expect(getDockerPortIneligibilityCode(invalidTarget)).toBe('invalid_target');

    const routes: Route[] = [
      {
        id: 'route-1',
        project_id: 'proj-1',
        domain: 'api.localhost',
        target: { host: '127.0.0.1', port: 8080 },
        tls_mode: 'InternalCa',
        status: 'Active',
        created_at_epoch_s: 1000,
        websocket_support: true,
        custom_headers: [],
      },
      {
        id: 'route-v6',
        project_id: 'proj-1',
        domain: 'v6.localhost',
        target: { host: '[::1]', port: 8081 },
        tls_mode: 'InternalCa',
        status: 'Active',
        created_at_epoch_s: 1000,
        websocket_support: true,
        custom_headers: [],
      },
      {
        id: 'route-lan',
        project_id: 'proj-1',
        domain: 'lan.localhost',
        target: { host: '192.168.1.50', port: 9000 },
        tls_mode: 'InternalCa',
        status: 'Active',
        created_at_epoch_s: 1000,
        websocket_support: true,
        custom_headers: [],
      },
    ];
    expect(findMatchingRouteForBinding(wildcardV6, routes)?.id).toBe('route-1');
    expect(findMatchingRouteForBinding(tcpLoopback, routes)).toBeNull();
    expect(findMatchingRouteForBinding(udpPort, routes)).toBeNull();
    expect(
      findMatchingRouteForBinding(
        {
          container_port: 80,
          protocol: 'tcp',
          host_ip: '[::1]',
          host_port: 8081,
          reachability: 'loopback_reachable',
          suggested_host_target: '[::1]:8081',
          reachability_note_code: 'loopback_published',
        },
        routes
      )?.id
    ).toBe('route-v6');
    expect(
      findMatchingRouteForBinding(
        {
          container_port: 80,
          protocol: 'tcp',
          host_ip: '::ffff:127.0.0.1',
          host_port: 8080,
          reachability: 'loopback_reachable',
          suggested_host_target: '127.0.0.1:8080',
          reachability_note_code: 'loopback_published',
        },
        routes
      )?.id
    ).toBe('route-1');
    expect(
      findMatchingRouteForBinding(
        {
          container_port: 80,
          protocol: 'tcp',
          host_ip: '192.168.1.50',
          host_port: 9000,
          reachability: 'specific_host_interface',
          suggested_host_target: '192.168.1.50:9000',
          reachability_note_code: 'specific_interface_published',
        },
        routes
      )?.id
    ).toBe('route-lan');
    expect(
      findMatchingRouteForBinding(
        {
          container_port: 80,
          protocol: 'tcp',
          host_ip: '127.0.0.1',
          host_port: 8081,
          reachability: 'loopback_reachable',
          suggested_host_target: '127.0.0.1:8081',
          reachability_note_code: 'loopback_published',
        },
        routes
      )
    ).toBeNull();

    const sctpPort = {
      container_port: 3868,
      protocol: 'sctp' as const,
      host_ip: '127.0.0.1',
      host_port: 3868,
      reachability: 'loopback_reachable' as const,
      suggested_host_target: '127.0.0.1:3868',
      reachability_note_code: 'loopback_published',
    };
    expect(isBindingQuickRouteEligible(sctpPort)).toBe(false);
    expect(getDockerPortIneligibilityCode(sctpPort)).toBe('non_tcp');

    expect(buildFallbackPublishSnippets(9229)).toEqual({
      cli: '-p 127.0.0.1:9229:9229',
      compose: '127.0.0.1:9229:9229',
    });
  });
});
