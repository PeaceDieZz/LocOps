/**
 * Reactive Certificate Service (Svelte 5) - LOC-0042.
 *
 * Coordinates TLS certificate discovery, CA trust state inspection,
 * 1-click system trust installation, root certificate export, and custom import workflows.
 */

import { invoke } from '@tauri-apps/api/core';
import type {
  CaTrustStatus,
  CertificateMetadata,
  ImportCertificatePayload,
} from '../../types/certificate';

class CertificateService {
  certificates = $state<CertificateMetadata[]>([]);
  caStatus = $state<CaTrustStatus | null>(null);
  isLoading = $state(false);
  isTrusting = $state(false);
  isImporting = $state(false);
  isExporting = $state(false);

  /**
   * Loads all active certificates (Caddy local CA, ACME, and custom imported).
   */
  async loadCertificates(): Promise<CertificateMetadata[]> {
    this.isLoading = true;
    try {
      const result = await invoke<CertificateMetadata[]>('certificates_list');
      this.certificates = result;
      return result;
    } catch (e) {
      console.error('Failed to load certificates from backend:', e);
      return this.certificates;
    } finally {
      this.isLoading = false;
    }
  }

  /**
   * Retrieves detailed certificate metadata by ID.
   */
  async getCertificate(id: string): Promise<CertificateMetadata | null> {
    try {
      return await invoke<CertificateMetadata | null>('certificates_get', { id });
    } catch (e) {
      console.error(`Failed to get certificate ${id}:`, e);
      return null;
    }
  }

  /**
   * Fetches current Caddy PKI local authority status and OS trust status.
   */
  async loadCaStatus(): Promise<CaTrustStatus | null> {
    try {
      const status = await invoke<CaTrustStatus>('certificates_get_ca_status');
      this.caStatus = status;
      return status;
    } catch (e) {
      console.error('Failed to query CA status:', e);
      return null;
    }
  }

  /**
   * Imports an external PEM certificate and private key.
   */
  async importCertificate(payload: ImportCertificatePayload): Promise<CertificateMetadata> {
    this.isImporting = true;
    try {
      const imported = await invoke<CertificateMetadata>('certificates_import', { payload });
      await this.loadCertificates();
      return imported;
    } finally {
      this.isImporting = false;
    }
  }

  /**
   * Deletes a custom certificate from storage and disk.
   */
  async deleteCertificate(id: string): Promise<boolean> {
    try {
      const deleted = await invoke<boolean>('certificates_delete', { id });
      if (deleted) {
        this.certificates = this.certificates.filter((c) => c.id !== id);
      }
      return deleted;
    } catch (e) {
      console.error(`Failed to delete certificate ${id}:`, e);
      throw e;
    }
  }

  /**
   * Exports the Caddy Local Authority root certificate.
   */
  async exportCaRoot(destinationPath?: string): Promise<string> {
    this.isExporting = true;
    try {
      return await invoke<string>('certificates_export_ca_root', {
        destinationPath: destinationPath ?? null,
      });
    } finally {
      this.isExporting = false;
    }
  }

  /**
   * Installs the Caddy Local Authority root certificate into the operating system trust store.
   */
  async trustCa(): Promise<CaTrustStatus> {
    this.isTrusting = true;
    try {
      const status = await invoke<CaTrustStatus>('certificates_trust_ca');
      this.caStatus = status;
      await this.loadCertificates();
      return status;
    } finally {
      this.isTrusting = false;
    }
  }

  /**
   * Uninstalls the Caddy Local Authority root certificate from the operating system trust store.
   */
  async untrustCa(): Promise<CaTrustStatus> {
    this.isTrusting = true;
    try {
      const status = await invoke<CaTrustStatus>('certificates_untrust_ca');
      this.caStatus = status;
      await this.loadCertificates();
      return status;
    } finally {
      this.isTrusting = false;
    }
  }
}

export const certificateService = new CertificateService();
