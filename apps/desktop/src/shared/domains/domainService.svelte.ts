import { SvelteSet } from 'svelte/reactivity';
import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import type {
  DnsDiagnosticResult,
  DomainRegistryEntry,
  HostsFileInspection,
  HostsMutationOutcome,
} from '../../types/domain';

interface RouteDiagnosticTarget {
  domain: string;
  status: string;
  target: {
    host: string;
    port: number;
  };
}

interface RefreshRouteDiagnosticsOptions {
  force?: boolean;
  ttlMs?: number;
  concurrency?: number;
}

const DEFAULT_DNS_CACHE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_DNS_CONCURRENCY = 3;

class DomainService {
  domains = $state<DomainRegistryEntry[]>([]);
  diagnosticsCache = $state<Record<string, DnsDiagnosticResult>>({});
  checkingDomains = $state<Record<string, boolean>>({});
  isBatchRefreshing = $state(false);
  isLoading = $state(false);
  activeDiagnosingDomain = $state<string | null>(null);
  error = $state<string | null>(null);
  private inflight = new Map<string, Promise<DnsDiagnosticResult>>();

  /**
   * Fetches all registered domains from SQLite storage.
   */
  async loadDomains(): Promise<DomainRegistryEntry[]> {
    this.isLoading = true;
    try {
      const list = await invoke<DomainRegistryEntry[]>('domain_registry_list');
      this.domains = list;
      // Populate diagnostics cache from persistent entries
      for (const entry of list) {
        if (entry.last_diagnostic) {
          this.diagnosticsCache[entry.domain.toLowerCase()] = entry.last_diagnostic;
        }
      }
      this.error = null;
      return list;
    } catch (err: unknown) {
      this.error = formatAppError(err);
      return [];
    } finally {
      this.isLoading = false;
    }
  }

  /**
   * Registers a domain into the domain inventory.
   */
  async registerDomain(
    domain: string,
    expectedIp?: string,
    notes?: string
  ): Promise<DomainRegistryEntry> {
    const entry = await invoke<DomainRegistryEntry>('domain_registry_register', {
      domain,
      expectedIp: expectedIp || null,
      notes: notes || null,
    });
    await this.loadDomains();
    return entry;
  }

  /**
   * Deletes a domain from the registry.
   */
  async deleteDomain(domain: string): Promise<boolean> {
    const deleted = await invoke<boolean>('domain_registry_delete', { domain });
    if (deleted) {
      delete this.diagnosticsCache[domain.toLowerCase()];
      await this.loadDomains();
    }
    return deleted;
  }

  /**
   * Synchronizes domain inventory with all routes stored in the database.
   */
  async syncRoutes(): Promise<number> {
    this.isLoading = true;
    try {
      const added = await invoke<number>('domain_registry_sync_routes');
      await this.loadDomains();
      return added;
    } catch (err: unknown) {
      this.error = formatAppError(err);
      return 0;
    } finally {
      this.isLoading = false;
    }
  }

  /**
   * Runs complete DNS, hosts, and live TCP socket probes on a target domain name.
   * Deduplicates concurrent checks for the same domain.
   */
  async diagnoseDomain(
    domain: string,
    customExpectedIp?: string,
    targetHost?: string | null,
    targetPort?: number | null
  ): Promise<DnsDiagnosticResult> {
    const key = domain.trim().toLowerCase();
    const existing = this.inflight.get(key);
    if (existing) {
      return existing;
    }

    this.activeDiagnosingDomain = key;
    this.checkingDomains[key] = true;

    const promise = (async () => {
      try {
        const payload: Record<string, unknown> = {
          domain,
          customExpectedIp: customExpectedIp || null,
        };
        if (targetHost && targetPort) {
          payload.targetHost = targetHost;
          payload.targetPort = targetPort;
        }
        const result = await invoke<DnsDiagnosticResult>('domain_diagnose', payload);
        this.diagnosticsCache[key] = result;
        return result;
      } catch (err: unknown) {
        this.error = formatAppError(err);
        throw err;
      } finally {
        this.inflight.delete(key);
        delete this.checkingDomains[key];
        if (this.activeDiagnosingDomain === key) {
          this.activeDiagnosingDomain = null;
        }
      }
    })();

    this.inflight.set(key, promise);
    return promise;
  }

  /**
   * Automatically refreshes DNS diagnostics in the background for active routes whose cache
   * is missing or older than `ttlMs` (default 5 minutes), with bounded concurrency.
   */
  async refreshRouteDiagnostics(
    routes: RouteDiagnosticTarget[],
    options: RefreshRouteDiagnosticsOptions = {}
  ): Promise<void> {
    const force = options.force ?? false;
    const ttlMs = options.ttlMs ?? DEFAULT_DNS_CACHE_TTL_MS;
    const concurrency = Math.max(1, options.concurrency ?? DEFAULT_DNS_CONCURRENCY);
    const nowMs = Date.now();

    const seen = new SvelteSet<string>();
    const queue: RouteDiagnosticTarget[] = [];
    for (const route of routes) {
      if (route.status !== 'Active') continue;
      const key = route.domain.trim().toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);

      if (!force) {
        const cached = this.diagnosticsCache[key];
        if (cached && nowMs - cached.checked_at_epoch_s * 1000 < ttlMs) {
          continue;
        }
      }
      queue.push(route);
    }

    if (queue.length === 0) return;

    this.isBatchRefreshing = true;
    let cursor = 0;
    const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
      while (cursor < queue.length) {
        const idx = cursor++;
        const item = queue[idx];
        if (!item) break;
        try {
          await this.diagnoseDomain(item.domain, undefined, item.target.host, item.target.port);
        } catch {
          // Background refresh ignores individual domain failures so remaining routes complete
        }
      }
    });

    try {
      await Promise.all(workers);
    } finally {
      this.isBatchRefreshing = false;
    }
  }

  /**
   * Inspects the local operating system hosts file directly.
   */
  async inspectHostsFile(domain?: string): Promise<HostsFileInspection> {
    return await invoke<HostsFileInspection>('domain_inspect_hosts_file', {
      domain: domain || null,
    });
  }

  /**
   * Inserts `127.0.0.1 <domain>` into the isolated LocOps-managed block of the system hosts file.
   */
  async upsertManagedHostsEntry(domain: string): Promise<HostsMutationOutcome> {
    return await invoke<HostsMutationOutcome>('domain_hosts_upsert_entry', { domain });
  }

  /**
   * Removes `<domain>` strictly from the isolated LocOps-managed block of the system hosts file.
   */
  async removeManagedHostsEntry(domain: string): Promise<HostsMutationOutcome> {
    return await invoke<HostsMutationOutcome>('domain_hosts_remove_entry', { domain });
  }

  /**
   * Retrieves a cached diagnostic result for a given domain if available.
   */
  getCachedDiagnostic(domain: string): DnsDiagnosticResult | undefined {
    return this.diagnosticsCache[domain.trim().toLowerCase()];
  }
}

export const domainService = new DomainService();
