import { invoke } from '@tauri-apps/api/core';
import { formatAppError } from '../i18n/localizationService.svelte';
import type {
  DnsDiagnosticResult,
  DomainRegistryEntry,
  HostsFileInspection,
} from '../../types/domain';

class DomainService {
  domains = $state<DomainRegistryEntry[]>([]);
  diagnosticsCache = $state<Record<string, DnsDiagnosticResult>>({});
  isLoading = $state(false);
  activeDiagnosingDomain = $state<string | null>(null);
  error = $state<string | null>(null);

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
   */
  async diagnoseDomain(
    domain: string,
    customExpectedIp?: string,
    targetHost?: string | null,
    targetPort?: number | null
  ): Promise<DnsDiagnosticResult> {
    const key = domain.trim().toLowerCase();
    this.activeDiagnosingDomain = key;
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
      this.activeDiagnosingDomain = null;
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
   * Retrieves a cached diagnostic result for a given domain if available.
   */
  getCachedDiagnostic(domain: string): DnsDiagnosticResult | undefined {
    return this.diagnosticsCache[domain.trim().toLowerCase()];
  }
}

export const domainService = new DomainService();
