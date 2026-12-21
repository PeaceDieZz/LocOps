/**
 * TypeScript contracts for TLS Certificates and CA Trust workflows (LOC-0042).
 */

export type CertificateSource =
  'caddy_internal_ca' | 'caddy_acme' | 'custom_imported' | 'self_signed';

export type CertificateStatus =
  'valid' | 'expiring_soon' | 'expired' | 'revoked' | 'untrusted_root';

export interface CertificateMetadata {
  id: string;
  source: CertificateSource;
  subject_cn: string;
  sans: string[];
  issuer: string;
  not_before_epoch_s: number;
  not_after_epoch_s: number;
  serial_number: string;
  fingerprint_sha256: string;
  key_algorithm: string;
  is_root_ca: boolean;
  status: CertificateStatus;
  days_until_expiry: number;
  in_use_by_routes: string[];
  cert_path?: string | null;
  key_ref?: string | null;
  created_at_epoch_s: number;
}

export interface CaTrustStatus {
  ca_id: string;
  ca_name: string;
  root_common_name: string;
  is_system_trusted: boolean;
  root_cert_pem?: string | null;
  root_cert_path?: string | null;
  trust_store_name?: string | null;
  thumbprint_sha256: string;
  remediation_hint?: string | null;
}

export interface ImportCertificatePayload {
  certificatePem: string;
  privateKeyPem: string;
  description?: string;
}
