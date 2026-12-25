<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { Badge, Button, Card, Icon, Modal, Tooltip, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { routeService } from '../routes/routeService.svelte';
  import { isTauriEnvironment } from '../layout/window';
  import { certificateService } from './certificateService.svelte';
  import { formatCertificateValidity, getCertificateValidityTone } from './certificateDisplay';
  import CertificateModal from './CertificateModal.svelte';
  import ImportCertificateModal from './ImportCertificateModal.svelte';
  import type { CertificateMetadata } from '../../types/certificate';

  let selectedCert = $state<CertificateMetadata | null>(null);
  let showCertModal = $state(false);
  let showImportCertModal = $state(false);
  let certToDelete = $state<CertificateMetadata | null>(null);
  let showDeleteCertModal = $state(false);
  let isDeletingCert = $state(false);

  let certificates = $derived(certificateService.certificates);
  let caStatus = $derived(certificateService.caStatus);
  let isTrustingCa = $derived(certificateService.isTrusting);
  let isExportingCa = $derived(certificateService.isExporting);

  async function refreshCertificates(): Promise<void> {
    try {
      await Promise.all([certificateService.loadCertificates(), certificateService.loadCaStatus()]);
    } catch {
      // ignore
    }
  }

  function isCaPermissionCancellation(err: unknown): boolean {
    if (
      typeof err === 'object' &&
      err !== null &&
      'code' in err &&
      (err as { code?: unknown }).code === 'PERMISSION_DENIED'
    ) {
      return true;
    }
    const text = formatAppError(err).toLowerCase();
    return text.includes('permission_denied') || text.includes('cancelled by the user');
  }

  async function handleTrustCa(): Promise<void> {
    try {
      const status = await certificateService.trustCa();
      if (status.is_system_trusted) {
        notificationService.success(t('certificates.trustSuccess'), t('certificates.caTrusted'));
      } else {
        notificationService.info(t('certificates.trustCancelled'), t('certificates.caUntrusted'));
      }
    } catch (err: unknown) {
      if (isCaPermissionCancellation(err)) {
        notificationService.info(t('certificates.trustCancelled'), t('certificates.caUntrusted'));
        return;
      }
      const formatted = formatAppError(err);
      notificationService.error(t('certificates.caUntrusted'), formatted);
    }
  }

  async function handleUntrustCa(): Promise<void> {
    try {
      const status = await certificateService.untrustCa();
      if (!status.is_system_trusted) {
        notificationService.warning(
          t('certificates.untrustSuccess'),
          t('certificates.caUntrusted')
        );
      } else {
        notificationService.info(t('certificates.untrustCancelled'), t('certificates.caTrusted'));
      }
    } catch (err: unknown) {
      if (isCaPermissionCancellation(err)) {
        notificationService.info(t('certificates.untrustCancelled'), t('certificates.caTrusted'));
        return;
      }
      const formatted = formatAppError(err);
      notificationService.error(t('certificates.error.operationFailed'), formatted);
    }
  }

  async function handleExportCa(): Promise<void> {
    try {
      const path = await certificateService.exportCaRoot();
      notificationService.success(
        t('certificates.exportSuccess', { path }),
        t('certificates.exportRoot')
      );
    } catch (err: unknown) {
      notificationService.error(t('certificates.exportRoot'), formatAppError(err));
    }
  }

  async function confirmDeleteCert(): Promise<void> {
    if (!certToDelete) return;
    isDeletingCert = true;
    try {
      await certificateService.deleteCertificate(certToDelete.id);
      notificationService.success(t('certificates.deleted'), certToDelete.subject_cn);
      showDeleteCertModal = false;
      certToDelete = null;
    } catch (err: unknown) {
      notificationService.error(t('certificates.deleteConfirmTitle'), formatAppError(err));
    } finally {
      isDeletingCert = false;
    }
  }

  function getCertStatusVariant(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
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

  function getCertStatusLabel(status: string): string {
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

  function getCertSourceLabel(source: string): string {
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

  let lastActiveRouteSig = '';
  const activeRouteSignature = $derived(
    routeService.routes
      .filter((r) => r.status === 'Active')
      .map((r) => `${r.id}:${r.domain}:${r.tls_mode}`)
      .join('|')
  );

  $effect(() => {
    const sig = activeRouteSignature;
    untrack(() => {
      if (lastActiveRouteSig && sig !== lastActiveRouteSig) {
        void refreshCertificates();
      }
      lastActiveRouteSig = sig;
    });
  });

  onMount(() => {
    lastActiveRouteSig = activeRouteSignature;
    void refreshCertificates();

    let disposed = false;
    let unlistenGateway: (() => void) | null = null;

    if (isTauriEnvironment()) {
      void import('@tauri-apps/api/event')
        .then(async ({ listen }) => {
          const u = await listen('locops://gateway-changed', () => {
            void refreshCertificates();
          });
          if (disposed) {
            u();
          } else {
            unlistenGateway = u;
          }
        })
        .catch(() => {});
    }

    return () => {
      disposed = true;
      unlistenGateway?.();
    };
  });
</script>

<!-- HTTPS & Certificates Card -->
<Card>
  <div class="flex flex-col gap-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2">
          <h3 class="m-0 text-base font-semibold text-foreground">{t('certificates.cardTitle')}</h3>
          <Badge variant="neutral" size="sm">TLS &amp; PKI</Badge>
        </div>
        <p class="m-0 text-[13px] text-secondary-fg">{t('certificates.cardDesc')}</p>
      </div>
      <Button
        variant="secondary"
        size="sm"
        onclick={() => {
          showImportCertModal = true;
        }}
      >
        <Icon name="plus" size={14} />
        <span>{t('certificates.importButton')}</span>
      </Button>
    </div>

    <!-- Caddy Local CA Trust Banner -->
    <div
      class={cn(
        'flex flex-wrap items-center justify-between gap-4 rounded-[var(--radius-md)] border p-3.5',
        caStatus?.is_system_trusted
          ? 'border-success-border bg-success-bg/50'
          : 'border-warning-border bg-warning-bg/50'
      )}
    >
      <div class="flex min-w-0 flex-1 items-start gap-3">
        <div
          class={cn(
            'flex size-9 shrink-0 items-center justify-center rounded-[var(--radius-sm)] border',
            caStatus?.is_system_trusted
              ? 'border-success-border bg-success-bg text-success-fg'
              : 'border-warning-border bg-warning-bg text-warning-fg'
          )}
        >
          <Icon name="shield" size={18} />
        </div>
        <div class="flex min-w-0 flex-col gap-1">
          <div class="flex flex-wrap items-center gap-2">
            <span class="text-[13px] font-semibold text-foreground">
              {t('certificates.caBannerTitle')}
            </span>
            <Badge variant={caStatus?.is_system_trusted ? 'success' : 'warning'} size="sm">
              {caStatus?.is_system_trusted
                ? t('certificates.caTrusted')
                : t('certificates.caUntrusted')}
            </Badge>
          </div>
          <span class="text-xs leading-relaxed text-secondary-fg">
            {#if caStatus?.is_system_trusted}
              {t('gateway.caTrustedBannerDesc')}
            {:else}
              {t('certificates.caUntrustedDesc')}
            {/if}
          </span>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        {#if !caStatus?.is_system_trusted}
          <Button variant="primary" size="sm" onclick={handleTrustCa} disabled={isTrustingCa}>
            <Icon name="shield" size={14} />
            <span>
              {isTrustingCa ? t('gateway.installingTrust') : t('certificates.trustButton')}
            </span>
          </Button>
        {:else}
          <Button variant="outline" size="sm" onclick={handleUntrustCa} disabled={isTrustingCa}>
            {isTrustingCa ? t('gateway.revokingTrust') : t('certificates.untrustButton')}
          </Button>
        {/if}
        <Button variant="secondary" size="sm" onclick={handleExportCa} disabled={isExportingCa}>
          <Icon name="download" size={14} />
          <span>{isExportingCa ? t('gateway.exportingCa') : t('certificates.exportRoot')}</span>
        </Button>
      </div>
    </div>

    <!-- Certificates Table -->
    {#if certificates.length === 0}
      <div
        class="flex flex-col items-center justify-center gap-2 rounded-[var(--radius-md)] border border-dashed border-border bg-background/50 px-4 py-8 text-center text-muted-fg"
      >
        <Icon name="lock" size={26} strokeWidth={1.5} />
        <span class="text-sm font-semibold text-foreground">{t('certificates.emptyTitle')}</span>
        <span class="max-w-md text-xs text-secondary-fg">{t('certificates.emptyDesc')}</span>
      </div>
    {:else}
      <div
        class="divide-y divide-border-subtle overflow-hidden rounded-[var(--radius-md)] border border-border-subtle bg-background"
      >
        {#each certificates as cert (cert.id)}
          <div
            class="grid grid-cols-1 items-center gap-3 px-4 py-3 transition-colors hover:bg-surface-hover/40 md:grid-cols-[2.1fr_1.2fr_0.9fr_1fr_1.3fr_128px]"
          >
            <!-- CN + SANs -->
            <div class="flex min-w-0 items-center gap-2.5">
              <Icon name="lock" size={14} class="shrink-0 text-accent" />
              <div class="flex min-w-0 flex-col">
                <span class="truncate text-[13px] font-semibold text-foreground">
                  {cert.subject_cn}
                </span>
                {#if cert.sans.length > 0}
                  <span class="truncate font-mono text-[11px] text-muted-fg">
                    {cert.sans.slice(0, 3).join(', ')}{cert.sans.length > 3
                      ? ` +${cert.sans.length - 3}`
                      : ''}
                  </span>
                {/if}
              </div>
            </div>

            <!-- Source -->
            <div>
              <Badge variant="neutral" size="sm">{getCertSourceLabel(cert.source)}</Badge>
            </div>

            <!-- Validity -->
            <div>
              {@const validityTone = getCertificateValidityTone(cert)}
              <span
                class={cn(
                  'font-mono text-xs tabular-nums',
                  validityTone === 'danger'
                    ? 'font-semibold text-danger-fg'
                    : validityTone === 'warning'
                      ? 'font-semibold text-warning-fg'
                      : 'text-secondary-fg'
                )}
              >
                {formatCertificateValidity(cert, t)}
              </span>
            </div>

            <!-- Status -->
            <div>
              <Badge variant={getCertStatusVariant(cert.status)} size="sm">
                {getCertStatusLabel(cert.status)}
              </Badge>
            </div>

            <!-- Bound Routes -->
            <div class="min-w-0">
              {#if cert.in_use_by_routes.length > 0}
                <Tooltip text={cert.in_use_by_routes.join(', ')}>
                  <Badge variant="info" size="sm">
                    {t('certificates.routesCount', { count: cert.in_use_by_routes.length })}
                  </Badge>
                </Tooltip>
              {:else}
                <span class="text-xs text-muted-fg">{t('certificates.noRoutes')}</span>
              {/if}
            </div>

            <!-- Actions -->
            <div class="flex items-center justify-end gap-1">
              <Button
                variant="ghost"
                size="sm"
                onclick={() => {
                  selectedCert = cert;
                  showCertModal = true;
                }}
              >
                {t('certificates.viewDetails')}
              </Button>
              {#if cert.source === 'custom_imported'}
                <Tooltip text={t('certificates.deleteConfirmTitle')}>
                  <Button
                    variant="ghost"
                    size="icon"
                    ariaLabel={t('certificates.deleteConfirmTitle')}
                    onclick={() => {
                      certToDelete = cert;
                      showDeleteCertModal = true;
                    }}
                  >
                    <Icon name="trash" size={14} class="text-danger-fg" />
                  </Button>
                </Tooltip>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</Card>

<!-- Certificate Details Modal -->
<CertificateModal
  isOpen={showCertModal}
  certificate={selectedCert}
  onClose={() => {
    showCertModal = false;
    selectedCert = null;
  }}
/>

<!-- Import Certificate Modal -->
<ImportCertificateModal
  isOpen={showImportCertModal}
  onClose={() => {
    showImportCertModal = false;
  }}
  onSuccess={() => {
    void refreshCertificates();
  }}
/>

<!-- Delete Certificate Confirmation Modal -->
<Modal
  open={showDeleteCertModal}
  onclose={() => {
    showDeleteCertModal = false;
    certToDelete = null;
  }}
  title={t('certificates.deleteConfirmTitle')}
  size="sm"
>
  <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">
    {t('certificates.deleteConfirmDesc', { cn: certToDelete?.subject_cn ?? '' })}
  </p>
  {#snippet footer()}
    <Button
      variant="ghost"
      onclick={() => {
        showDeleteCertModal = false;
        certToDelete = null;
      }}
    >
      {t('projects.cancel')}
    </Button>
    <Button variant="danger" loading={isDeletingCert} onclick={confirmDeleteCert}>
      {isDeletingCert ? t('gateway.deletingCert') : t('common.delete')}
    </Button>
  {/snippet}
</Modal>
