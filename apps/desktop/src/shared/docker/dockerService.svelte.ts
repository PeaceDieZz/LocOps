import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import type { BackendProbeResult, Route } from '../../types/route';
import type {
  DockerContainerSummary,
  DockerDiscoveryReport,
  DockerPortBinding,
  DockerQuickRouteRequest,
  DockerQuickRouteSuggestion,
} from '../../types/docker';

export function normalizeDockerMatchHost(host: string | null | undefined): string {
  let cleaned = (host ?? '').trim().toLowerCase();
  if (cleaned.startsWith('[') && cleaned.endsWith(']') && cleaned.length >= 2) {
    cleaned = cleaned.slice(1, -1);
  }
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice('::ffff:'.length);
  }
  if (
    !cleaned ||
    cleaned === 'localhost' ||
    cleaned === '0.0.0.0' ||
    cleaned === '::' ||
    cleaned === '0:0:0:0:0:0:0:0'
  ) {
    return '127.0.0.1';
  }
  if (cleaned === '0:0:0:0:0:0:0:1') {
    return '::1';
  }
  return cleaned;
}

export function isBindingQuickRouteEligible(binding: DockerPortBinding): boolean {
  return (
    binding.protocol === 'tcp' &&
    Boolean(binding.host_port && binding.host_port > 0) &&
    Boolean(binding.suggested_host_target) &&
    binding.reachability !== 'unpublished_container_port'
  );
}

export function getDockerPortIneligibilityCode(
  binding: DockerPortBinding
): 'unpublished' | 'non_tcp' | 'invalid_target' | null {
  if (binding.protocol !== 'tcp') {
    return 'non_tcp';
  }
  if (!binding.host_port || binding.reachability === 'unpublished_container_port') {
    return 'unpublished';
  }
  if (!binding.suggested_host_target) {
    return 'invalid_target';
  }
  return null;
}

export function findMatchingRouteForBinding(
  binding: DockerPortBinding,
  routes: Route[]
): Route | null {
  if (!isBindingQuickRouteEligible(binding) || !binding.host_port) {
    return null;
  }
  const bindingHost =
    binding.reachability === 'all_interfaces_reachable'
      ? '127.0.0.1'
      : normalizeDockerMatchHost(binding.host_ip);

  return (
    routes.find(
      (r) =>
        r.target.port === binding.host_port &&
        normalizeDockerMatchHost(r.target.host) === bindingHost
    ) ?? null
  );
}

export function buildFallbackPublishSnippets(containerPort: number): {
  cli: string;
  compose: string;
} {
  return {
    cli: `-p 127.0.0.1:${containerPort}:${containerPort}`,
    compose: `127.0.0.1:${containerPort}:${containerPort}`,
  };
}

export function filterDockerContainers(
  containers: DockerContainerSummary[],
  searchQuery: string
): DockerContainerSummary[] {
  const q = searchQuery.trim().toLowerCase();
  if (!q) return containers;

  return containers.filter((c) => {
    const portMatch = c.ports.some(
      (p) =>
        String(p.container_port).includes(q) ||
        (p.host_port && String(p.host_port).includes(q)) ||
        (p.suggested_host_target && p.suggested_host_target.toLowerCase().includes(q))
    );
    return (
      c.name.toLowerCase().includes(q) ||
      c.image.toLowerCase().includes(q) ||
      c.short_id.toLowerCase().includes(q) ||
      Boolean(c.compose_project?.toLowerCase().includes(q)) ||
      Boolean(c.compose_service?.toLowerCase().includes(q)) ||
      portMatch
    );
  });
}

export function resolveProbeHostPort(
  binding: DockerPortBinding
): { host: string; port: number } | null {
  if (!binding.host_port || !binding.suggested_host_target) return null;
  return { host: normalizeDockerMatchHost(binding.host_ip), port: binding.host_port };
}

export function safeDockerMetadataEntries(
  container: DockerContainerSummary
): Array<[string, string]> {
  return Object.entries(container.safe_labels).filter(
    ([k]) => k !== 'com.docker.compose.project' && k !== 'com.docker.compose.service'
  );
}

class DockerService {
  report = $state<DockerDiscoveryReport | null>(null);
  isLoading = $state(false);
  error = $state<string | null>(null);
  probingKey = $state<string | null>(null);
  suggestingKey = $state<string | null>(null);
  portProbes = $state<Record<string, BackendProbeResult>>({});
  private initialized = false;
  private initPromise: Promise<void> | null = null;

  async init(forceRefresh = false): Promise<void> {
    if (this.initialized && !forceRefresh) return;
    if (this.initPromise && !forceRefresh) return this.initPromise;
    this.initialized = true;
    this.initPromise = this.discover()
      .then(() => undefined)
      .catch(() => {
        // Background init failure is surfaced in error banner when visiting DockerView
      })
      .finally(() => {
        this.initPromise = null;
      });
    await this.initPromise;
  }

  async discover(): Promise<DockerDiscoveryReport> {
    this.isLoading = true;
    this.error = null;
    try {
      const next = await invoke<DockerDiscoveryReport>('docker_discover_containers');
      this.report = next;
      return next;
    } catch (err: unknown) {
      this.error = formatAppError(err);
      throw err;
    } finally {
      this.isLoading = false;
    }
  }

  async probePublishedPort(host: string, port: number): Promise<BackendProbeResult> {
    const key = `${host}:${port}`;
    this.probingKey = key;
    try {
      const result = await invoke<BackendProbeResult>('docker_probe_published_port', {
        host,
        port,
      });
      this.portProbes = { ...this.portProbes, [key]: result };
      return result;
    } finally {
      this.probingKey = null;
    }
  }

  async suggestQuickRoute(request: DockerQuickRouteRequest): Promise<DockerQuickRouteSuggestion> {
    const key = `${request.shortId}:${request.binding.host_port ?? 0}->${request.binding.container_port}/${request.binding.protocol}`;
    this.suggestingKey = key;
    try {
      const suggestion = await invoke<DockerQuickRouteSuggestion>('docker_suggest_quick_route', {
        request,
      });
      if (suggestion.probe_result && suggestion.suggested_host && suggestion.suggested_port) {
        const probeKey = `${suggestion.suggested_host}:${suggestion.suggested_port}`;
        this.portProbes = { ...this.portProbes, [probeKey]: suggestion.probe_result };
      }
      return suggestion;
    } finally {
      this.suggestingKey = null;
    }
  }

  clear(): void {
    this.report = null;
    this.error = null;
    this.probingKey = null;
    this.suggestingKey = null;
    this.portProbes = {};
    this.initialized = false;
  }
}

export const dockerService = new DockerService();
