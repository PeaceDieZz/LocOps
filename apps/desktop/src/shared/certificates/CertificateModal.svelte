<script lang="ts">
  import { localizationStore, t } from '../i18n/localizationService.svelte';
  import { Badge, Button, CopyButton, Icon, Modal } from '../ui';
  import { formatCertificateValidity, getCertificateValidityTone } from './certificateDisplay';
  import type { CertificateMetadata } from '../../types/certificate';

  interface Props {
    isOpen: boolean;
    certificate: CertificateMetadata | null;
    onClose: () => void;
  }

  let { isOpen, certificate, onClose }: Props = $props();

  function formatDate(epochSecs: number): string {
    if (!epochSecs) return '—';
    try {
      return new Intl.DateTimeFormat(localizationStore.locale, {
        dateStyle: 'medium',
        timeStyle: 'short',
      }).format(new Date(epochSecs * 1000));
    } catch {
      return new Date(epochSecs * 1000).toLocaleString();
    }
  }

  function getStatusVariant(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
    switch (status) {
      case 'valid':
        return 'success';
      case 'expiring_soon':
        return 'warning';
      case 'expired':
      case 'revoked':
        return 'danger';
      case 'untrusted_root':
        return 'warning';
      default:
        return 'neutral';
    }
  }

  function getStatusLabel(status: string): string {
    switch (status) {
      case 'valid':
        return t('certificates.statusValid');
      case 'expiring_soon':
        return t('certificates.statusExpiringSoon');
      case 'expired':
        return t('certificates.statusExpired');
      case 'revoked':
        return t('certificates.statusRevoked');
      case 'untrusted_root':
        return t('certificates.statusUntrustedRoot');
      default:
        return status;
    }
  }

  function getSourceLabel(source: string): string {
    switch (source) {
      case 'caddy_internal_ca':
        return t('certificates.sourceCaddyInternal');
      case 'caddy_acme':
        return t('certificates.sourceCaddyAcme');
      case 'custom_imported':
        return t('certificates.sourceCustom');
      case 'self_signed':
        return t('certificates.sourceSelfSigned');
      default:
        return source;
    }
  }
</script>

<Modal open={isOpen} onclose={onClose} title={t('certificates.modalTitle')} size="lg">
  {#if certificate}
    <div class="flex flex-col gap-4">
      <!-- Header Banner -->
      <div
        class="flex items-center gap-3.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5"
      >
        <div
          class="flex size-10 shrink-0 items-center justify-center rounded-[var(--radius-sm)] border border-border bg-background text-accent"
        >
          <Icon name="lock" size={20} />
        </div>
        <div class="flex min-w-0 flex-1 flex-col gap-0.5">
          <div class="flex items-center justify-between gap-2">
            <span class="truncate text-base font-semibold text-foreground">
              {certificate.subject_cn}
            </span>
            <Badge variant={getStatusVariant(certificate.status)} size="sm">
              {getStatusLabel(certificate.status)}
            </Badge>
          </div>
          <span class="text-xs text-muted-fg">{getSourceLabel(certificate.source)}</span>
        </div>
      </div>

      <!-- Detail Grid -->
      <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
        {#if certificate.sans && certificate.sans.length > 0}
          <div class="flex flex-col gap-1.5 sm:col-span-2">
            <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
              {t('certificates.sans')}
            </span>
            <div class="flex flex-wrap gap-1.5">
              {#each certificate.sans as san (san)}
                <code
                  class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-xs text-secondary-fg"
                >
                  {san}
                </code>
              {/each}
            </div>
          </div>
        {/if}

        <div class="flex flex-col gap-1">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.issuer')}
          </span>
          <span class="text-[13px] break-all text-foreground">{certificate.issuer || '—'}</span>
        </div>

        <div class="flex flex-col gap-1">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.keyAlgorithm')}
          </span>
          <span class="font-mono text-[13px] text-foreground">
            {certificate.key_algorithm || '—'}
          </span>
        </div>

        <div class="flex flex-col gap-1.5 sm:col-span-2">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.serialNumber')}
          </span>
          <div
            class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border bg-background px-3 py-2"
          >
            <code class="font-mono text-xs break-all text-secondary-fg">
              {certificate.serial_number || '—'}
            </code>
            {#if certificate.serial_number}
              <CopyButton text={certificate.serial_number} title={t('common.copy')} />
            {/if}
          </div>
        </div>

        <div class="flex flex-col gap-1.5 sm:col-span-2">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.fingerprint')}
          </span>
          <div
            class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border bg-background px-3 py-2"
          >
            <code class="font-mono text-xs break-all text-secondary-fg">
              {certificate.fingerprint_sha256}
            </code>
            <CopyButton
              text={certificate.fingerprint_sha256}
              title={t('certificates.copyFingerprint')}
            />
          </div>
        </div>

        <div class="flex flex-col gap-1">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.validity')} (Not Before)
          </span>
          <span class="text-[13px] text-foreground">
            {formatDate(certificate.not_before_epoch_s)}
          </span>
        </div>

        <div class="flex flex-col gap-1">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('certificates.validity')} (Not After)
          </span>
          <div class="flex items-center gap-2">
            <span class="text-[13px] text-foreground">
              {formatDate(certificate.not_after_epoch_s)}
            </span>
            {@const validityTone = getCertificateValidityTone(certificate)}
            <Badge
              variant={validityTone === 'danger'
                ? 'danger'
                : validityTone === 'warning'
                  ? 'warning'
                  : 'neutral'}
              size="sm"
            >
              {formatCertificateValidity(certificate, t)}
            </Badge>
          </div>
        </div>

        <div class="flex flex-col gap-1.5 sm:col-span-2">
          <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
            {t('routes.title')}
          </span>
          {#if certificate.in_use_by_routes && certificate.in_use_by_routes.length > 0}
            <div class="flex flex-wrap gap-1.5">
              {#each certificate.in_use_by_routes as route (route)}
                <code
                  class="rounded-[var(--radius-xs)] border border-info-border bg-info-bg px-2 py-0.5 font-mono text-xs text-info-fg"
                >
                  {route}
                </code>
              {/each}
            </div>
          {:else}
            <span class="text-[13px] text-muted-fg">{t('certificates.noRoutes')}</span>
          {/if}
        </div>

        {#if certificate.cert_path}
          <div class="flex flex-col gap-1.5 sm:col-span-2">
            <span class="text-[11px] font-semibold tracking-wide text-muted-fg uppercase">
              {t('certificates.certPath')}
            </span>
            <div
              class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border bg-background px-3 py-2"
            >
              <code class="font-mono text-xs break-all text-secondary-fg">
                {certificate.cert_path}
              </code>
              <CopyButton text={certificate.cert_path} title={t('common.copyPath')} />
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/if}

  {#snippet footer()}
    <Button variant="secondary" onclick={onClose}>
      {t('certificates.close')}
    </Button>
  {/snippet}
</Modal>
