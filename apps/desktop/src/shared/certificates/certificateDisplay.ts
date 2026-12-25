import type { CertificateMetadata } from '../../types/certificate';
import type { t } from '../i18n/localizationService.svelte';

export type CertificateValidityTone = 'danger' | 'warning' | 'neutral';

export function formatCertificateValidity(
  cert: CertificateMetadata,
  tFn: typeof t,
  nowEpochS?: number
): string {
  if (cert.status === 'expired') {
    return tFn('certificates.statusExpired');
  }

  if (cert.days_until_expiry >= 1) {
    return tFn('gateway.daysShort', { days: cert.days_until_expiry });
  }

  const now = Math.floor(nowEpochS ?? Date.now() / 1000);
  const remainingSeconds = cert.not_after_epoch_s - now;
  if (remainingSeconds <= 0) {
    return tFn('certificates.statusExpired');
  }

  const hours = Math.floor(remainingSeconds / 3600);
  if (hours >= 1) {
    return tFn('certificates.hoursShort', { hours });
  }

  return tFn('certificates.lessThanHour');
}

export function getCertificateValidityTone(cert: CertificateMetadata): CertificateValidityTone {
  switch (cert.status) {
    case 'expired':
    case 'revoked':
      return 'danger';
    case 'expiring_soon':
    case 'untrusted_root':
      return 'warning';
    default:
      return 'neutral';
  }
}
