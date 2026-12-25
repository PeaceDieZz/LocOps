import { describe, it, expect, vi, beforeEach } from 'vitest';
import type {
  CaTrustStatus,
  CertificateMetadata,
  ImportCertificatePayload,
} from '../src/types/certificate';

// Mock @tauri-apps/api/core
const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

import { certificateService } from '../src/shared/certificates/certificateService.svelte';
import {
  formatCertificateValidity,
  getCertificateValidityTone,
} from '../src/shared/certificates/certificateDisplay';

describe('Certificate Domain Contracts & Typing (LOC-0042)', () => {
  it('correctly models CertificateMetadata for internal CA', () => {
    const cert: CertificateMetadata = {
      id: 'cert_1234567890abcdef',
      source: 'caddy_internal_ca',
      subject_cn: 'Caddy Local Authority - ECC Root 2026',
      sans: ['caddy.internal'],
      issuer: 'Caddy Local Authority',
      not_before_epoch_s: 1700000000,
      not_after_epoch_s: 1731542400,
      serial_number: '01:23:45:67',
      fingerprint_sha256: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
      key_algorithm: 'ECDSA P-256',
      is_root_ca: true,
      status: 'valid',
      days_until_expiry: 365,
      in_use_by_routes: ['app.localhost', 'api.localhost'],
      cert_path: '/caddy/pki/authorities/local/root.crt',
      key_ref: null,
      created_at_epoch_s: 1700000000,
    };

    expect(cert.id).toBe('cert_1234567890abcdef');
    expect(cert.source).toBe('caddy_internal_ca');
    expect(cert.is_root_ca).toBe(true);
    expect(cert.status).toBe('valid');
    expect(cert.in_use_by_routes).toHaveLength(2);
    expect(cert.in_use_by_routes).toContain('app.localhost');

    const serialized = JSON.stringify(cert);
    const parsed = JSON.parse(serialized) as CertificateMetadata;
    expect(parsed).toEqual(cert);
  });

  it('correctly models CaTrustStatus', () => {
    const status: CaTrustStatus = {
      ca_id: 'local',
      ca_name: 'Caddy Local Authority',
      root_common_name: 'Caddy Local Authority - 2026 ECC Root',
      is_system_trusted: true,
      root_cert_pem: '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----',
      root_cert_path: 'C:\\Users\\User\\AppData\\Roaming\\Caddy\\pki\\authorities\\local\\root.crt',
      trust_store_name: 'Cert:\\CurrentUser\\Root',
      thumbprint_sha256: 'AA:BB:CC:DD:EE:FF',
      remediation_hint: null,
    };

    expect(status.ca_id).toBe('local');
    expect(status.is_system_trusted).toBe(true);
    expect(status.trust_store_name).toBe('Cert:\\CurrentUser\\Root');
  });
});

describe('Certificate Service Workflows & State (LOC-0042)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('loadCertificates queries certificates_list and updates reactive state', async () => {
    const mockCerts: CertificateMetadata[] = [
      {
        id: 'cert_1',
        source: 'caddy_internal_ca',
        subject_cn: 'test.localhost',
        sans: ['test.localhost'],
        issuer: 'Caddy Local Authority',
        not_before_epoch_s: 1700000000,
        not_after_epoch_s: 1731542400,
        serial_number: '1234',
        fingerprint_sha256: 'AA:BB',
        key_algorithm: 'RSA',
        is_root_ca: false,
        status: 'valid',
        days_until_expiry: 100,
        in_use_by_routes: ['test.localhost'],
        created_at_epoch_s: 1700000000,
      },
    ];

    mockInvoke.mockResolvedValueOnce(mockCerts);

    const result = await certificateService.loadCertificates();

    expect(mockInvoke).toHaveBeenCalledWith('certificates_list');
    expect(result).toHaveLength(1);
    expect(certificateService.certificates).toEqual(mockCerts);
    expect(certificateService.isLoading).toBe(false);
  });

  it('loadCaStatus queries certificates_get_ca_status and updates caStatus', async () => {
    const mockCa: CaTrustStatus = {
      ca_id: 'local',
      ca_name: 'Caddy Local Authority',
      root_common_name: 'Caddy Local Authority - ECC Root',
      is_system_trusted: false,
      thumbprint_sha256: '11:22:33',
    };

    mockInvoke.mockResolvedValueOnce(mockCa);

    const res = await certificateService.loadCaStatus();

    expect(mockInvoke).toHaveBeenCalledWith('certificates_get_ca_status');
    expect(res).toEqual(mockCa);
    expect(certificateService.caStatus?.is_system_trusted).toBe(false);
  });

  it('importCertificate invokes certificates_import and refreshes certificates', async () => {
    const payload: ImportCertificatePayload = {
      certificatePem: '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----',
      privateKeyPem: '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----',
      description: 'Dev wildcard',
    };

    const mockImported: CertificateMetadata = {
      id: 'cert_custom_1',
      source: 'custom_imported',
      subject_cn: '*.locops.internal',
      sans: ['*.locops.internal'],
      issuer: 'Custom Org',
      not_before_epoch_s: 1700000000,
      not_after_epoch_s: 1731542400,
      serial_number: '5678',
      fingerprint_sha256: 'CC:DD',
      key_algorithm: 'ECDSA',
      is_root_ca: false,
      status: 'valid',
      days_until_expiry: 200,
      in_use_by_routes: [],
      created_at_epoch_s: 1700000000,
    };

    mockInvoke.mockResolvedValueOnce(mockImported); // certificates_import
    mockInvoke.mockResolvedValueOnce([mockImported]); // certificates_list refresh

    const created = await certificateService.importCertificate(payload);

    expect(mockInvoke).toHaveBeenCalledWith('certificates_import', { payload });
    expect(created.id).toBe('cert_custom_1');
    expect(certificateService.certificates).toHaveLength(1);
  });

  it('deleteCertificate invokes certificates_delete and removes from list', async () => {
    certificateService.certificates = [
      {
        id: 'cert_to_del',
        source: 'custom_imported',
        subject_cn: 'del.test',
        sans: [],
        issuer: 'Self',
        not_before_epoch_s: 0,
        not_after_epoch_s: 0,
        serial_number: '0',
        fingerprint_sha256: '0',
        key_algorithm: 'RSA',
        is_root_ca: false,
        status: 'valid',
        days_until_expiry: 0,
        in_use_by_routes: [],
        created_at_epoch_s: 0,
      },
    ];

    mockInvoke.mockResolvedValueOnce(true);

    const deleted = await certificateService.deleteCertificate('cert_to_del');

    expect(mockInvoke).toHaveBeenCalledWith('certificates_delete', { id: 'cert_to_del' });
    expect(deleted).toBe(true);
    expect(certificateService.certificates).toHaveLength(0);
  });

  it('exportCaRoot calls certificates_export_ca_root and returns path', async () => {
    mockInvoke.mockResolvedValueOnce('C:\\test\\caddy-root.crt');

    const path = await certificateService.exportCaRoot('C:\\test\\caddy-root.crt');

    expect(mockInvoke).toHaveBeenCalledWith('certificates_export_ca_root', {
      destinationPath: 'C:\\test\\caddy-root.crt',
    });
    expect(path).toBe('C:\\test\\caddy-root.crt');
  });

  it('trustCa calls certificates_trust_ca, refreshes list and updates caStatus', async () => {
    const trustedStatus: CaTrustStatus = {
      ca_id: 'local',
      ca_name: 'Caddy Local Authority',
      root_common_name: 'Caddy Local Authority - ECC Root',
      is_system_trusted: true,
      thumbprint_sha256: '11:22:33',
    };

    mockInvoke.mockResolvedValueOnce(trustedStatus); // certificates_trust_ca
    mockInvoke.mockResolvedValueOnce([]); // certificates_list refresh

    const status = await certificateService.trustCa();

    expect(mockInvoke).toHaveBeenCalledWith('certificates_trust_ca');
    expect(status.is_system_trusted).toBe(true);
    expect(certificateService.caStatus?.is_system_trusted).toBe(true);
  });

  it('untrustCa calls certificates_untrust_ca, refreshes list and updates caStatus', async () => {
    const untrustedStatus: CaTrustStatus = {
      ca_id: 'local',
      ca_name: 'Caddy Local Authority',
      root_common_name: 'Caddy Local Authority - ECC Root',
      is_system_trusted: false,
      thumbprint_sha256: '11:22:33',
    };

    mockInvoke.mockResolvedValueOnce(untrustedStatus); // certificates_untrust_ca
    mockInvoke.mockResolvedValueOnce([]); // certificates_list refresh

    const status = await certificateService.untrustCa();

    expect(mockInvoke).toHaveBeenCalledWith('certificates_untrust_ca');
    expect(status.is_system_trusted).toBe(false);
    expect(certificateService.caStatus?.is_system_trusted).toBe(false);
  });
});

describe('Certificate Validity Display Formatting', () => {
  const mockT = ((key: string, params?: Record<string, string | number>) => {
    switch (key) {
      case 'certificates.statusExpired':
        return 'Expired';
      case 'gateway.daysShort':
        return `${params?.days}d`;
      case 'certificates.hoursShort':
        return `${params?.hours}h`;
      case 'certificates.lessThanHour':
        return '< 1h';
      default:
        return key;
    }
  }) as unknown as (key: string, params?: Record<string, string | number>) => string;

  const baseCert: CertificateMetadata = {
    id: 'cert_test',
    source: 'caddy_internal_ca',
    subject_cn: 'app.localhost',
    sans: ['app.localhost'],
    issuer: 'Caddy Local Authority',
    not_before_epoch_s: 1700000000,
    not_after_epoch_s: 1700043200,
    serial_number: '01',
    fingerprint_sha256: 'AA',
    key_algorithm: 'ECDSA P-256',
    is_root_ca: false,
    status: 'valid',
    days_until_expiry: 0,
    in_use_by_routes: [],
    created_at_epoch_s: 1700000000,
  };

  it('formats multi-day, 11h short-lived, <1h, and expired certificates accurately', () => {
    const now = 1700003600; // 1h after not_before, 11h left on 12h cert

    expect(
      formatCertificateValidity(
        { ...baseCert, days_until_expiry: 30, status: 'valid' },
        mockT as never,
        now
      )
    ).toBe('30d');

    expect(formatCertificateValidity(baseCert, mockT as never, now)).toBe('11h');
    expect(getCertificateValidityTone(baseCert)).toBe('neutral');

    const almostExpired: CertificateMetadata = {
      ...baseCert,
      not_after_epoch_s: now + 1800,
      status: 'expiring_soon',
    };
    expect(formatCertificateValidity(almostExpired, mockT as never, now)).toBe('< 1h');
    expect(getCertificateValidityTone(almostExpired)).toBe('warning');

    const expired: CertificateMetadata = {
      ...baseCert,
      not_after_epoch_s: now - 60,
      status: 'expired',
    };
    expect(formatCertificateValidity(expired, mockT as never, now)).toBe('Expired');
    expect(getCertificateValidityTone(expired)).toBe('danger');
  });
});
