<script lang="ts">
  import { untrack } from 'svelte';
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { domainService } from './domainService.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { navigationStore } from '../layout/navigation.svelte';
  import {
    isEligibleForManagedHosts,
    type DnsDiagnosticResult,
    type DomainKind,
  } from '../../types/domain';
  import { Badge, Button, Icon, Modal, Tooltip, cn } from '../ui';

  interface Props {
    domain: string;
    targetHost?: string | null;
    targetPort?: number | null;
    isOpen: boolean;
    onClose: () => void;
  }

  let { domain, targetHost = null, targetPort = null, isOpen, onClose }: Props = $props();

  let diagnostic = $state<DnsDiagnosticResult | null>(null);
  let isDiagnosing = $state(false);
  let isMutatingHosts = $state(false);
  let error = $state<string | null>(null);

  const hostsEligible = $derived(isEligibleForManagedHosts(diagnostic?.domain ?? domain));
  const hasLocopsManagedHosts = $derived(
    (diagnostic?.hosts_file.matching_entries ?? []).some((e) => e.is_locops_managed)
  );

  async function handleAddManagedHosts(): Promise<void> {
    if (!domain || isMutatingHosts) return;
    isMutatingHosts = true;
    try {
      const res = await domainService.upsertManagedHostsEntry(domain);
      if (res.status.kind === 'added') {
        notificationService.success(t('routes.toast.hostsAdded', { domain: res.domain }));
      } else if (
        res.status.kind === 'already_managed' ||
        res.status.kind === 'already_exists_external_loopback'
      ) {
        notificationService.info(t('routes.toast.hostsAlreadyExists', { domain: res.domain }));
      } else if (res.status.kind === 'conflict_external_ip') {
        notificationService.warning(
          t('routes.toast.hostsConflict', {
            domain: res.domain,
            ip: res.status.existing_ip,
            line: res.status.line_number,
          })
        );
      }
      await runDiagnostic();
    } catch (err: unknown) {
      notificationService.warning(
        t('routes.toast.hostsActionWarning', {
          domain,
          reason: formatAppError(err),
        })
      );
    } finally {
      isMutatingHosts = false;
    }
  }

  async function handleRemoveManagedHosts(): Promise<void> {
    if (!domain || isMutatingHosts) return;
    isMutatingHosts = true;
    try {
      const res = await domainService.removeManagedHostsEntry(domain);
      if (res.status.kind === 'removed') {
        notificationService.success(t('routes.toast.hostsRemoved', { domain: res.domain }));
      }
      await runDiagnostic();
    } catch (err: unknown) {
      notificationService.warning(
        t('routes.toast.hostsActionWarning', {
          domain,
          reason: formatAppError(err),
        })
      );
    } finally {
      isMutatingHosts = false;
    }
  }

  let endpointHealthy = $derived.by(() => {
    const probe = diagnostic?.endpoint_probe;
    if (!probe) return true;
    const gwListening = probe.gateway_http_reachable || probe.gateway_https_reachable;
    return probe.target_reachable && gwListening;
  });

  async function runDiagnostic(): Promise<void> {
    if (!domain) return;
    isDiagnosing = true;
    error = null;
    try {
      diagnostic = await domainService.diagnoseDomain(domain, undefined, targetHost, targetPort);
    } catch (err: unknown) {
      error = formatAppError(err);
    } finally {
      isDiagnosing = false;
    }
  }

  $effect(() => {
    const activeDomain = domain;
    if (isOpen && activeDomain) {
      untrack(() => {
        const cached = domainService.getCachedDiagnostic(activeDomain);
        if (cached && (!targetHost || cached.endpoint_probe)) {
          diagnostic = cached;
        } else {
          void runDiagnostic();
        }
      });
    }
  });

  function getKindLabel(kind?: DomainKind): string {
    switch (kind) {
      case 'localhost':
        return t('dns.kindLocalhost');
      case 'local_tld':
        return t('dns.kindLocalTld');
      case 'public_fqdn':
        return t('dns.kindPublicFqdn');
      default:
        return kind || '';
    }
  }
</script>

<Modal open={isOpen} size="lg" testId="dns-diagnostic-modal" onclose={onClose}>
  {#snippet header()}
    <div class="flex min-w-0 flex-1 flex-col gap-1.5">
      <div class="flex flex-wrap items-center gap-2">
        <h2 class="m-0 text-base font-semibold text-foreground">{t('dns.modalTitle')}</h2>
        {#if diagnostic}
          <Badge variant={diagnostic.kind === 'public_fqdn' ? 'warning' : 'info'} size="sm" pill>
            {getKindLabel(diagnostic.kind)}
          </Badge>
        {/if}
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <code
          class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-[13px] font-medium text-accent"
        >
          {domain}
        </code>
        {#if diagnostic}
          {#if diagnostic.issues.some((i) => i.severity === 'error')}
            <Badge variant="danger" size="sm" dot pill>{t('dns.statusError')}</Badge>
          {:else if diagnostic.issues.some((i) => i.severity === 'warning')}
            <Badge variant="warning" size="sm" dot pill>{t('dns.statusWarning')}</Badge>
          {:else if !endpointHealthy}
            <Badge variant="warning" size="sm" dot pill>{t('dns.statusTargetUnreachable')}</Badge>
          {:else}
            <Badge variant="success" size="sm" dot pill>
              {diagnostic.kind === 'public_fqdn' && !diagnostic.is_loopback
                ? t('dns.statusHealthyPublic')
                : t('dns.statusHealthy')}
            </Badge>
          {/if}
          <code
            class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-xs text-secondary-fg"
          >
            {t('dns.dnsLatencyLabel')}: {diagnostic.latency_ms}
            {t('common.ms')}
          </code>
        {/if}
      </div>
    </div>

    <button
      type="button"
      class="inline-flex size-7 shrink-0 items-center justify-center rounded-[var(--radius-sm)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      onclick={onClose}
      aria-label={t('common.close')}
    >
      <Icon name="x" size={14} />
    </button>
  {/snippet}

  <div class="flex min-h-[340px] flex-col gap-3.5">
    {#if isDiagnosing && !diagnostic}
      <div class="flex flex-1 flex-col items-center justify-center gap-2.5 py-10 text-secondary-fg">
        <span
          class="inline-block size-7 animate-spin rounded-full border-3 border-border border-t-accent"
          aria-hidden="true"
        ></span>
        <p class="m-0 text-sm">{t('dns.diagnosing')}</p>
      </div>
    {:else if error && !diagnostic}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-[13px] text-danger-fg"
        role="alert"
      >
        <Icon name="alert-triangle" size={17} class="shrink-0" />
        <span>{error}</span>
      </div>
    {:else if diagnostic}
      <div
        class={cn(
          'flex flex-col gap-3.5 transition-opacity duration-150',
          isDiagnosing && 'pointer-events-none opacity-55'
        )}
      >
        {#if error}
          <div
            class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-[13px] text-danger-fg"
            role="alert"
          >
            <Icon name="alert-triangle" size={17} class="shrink-0" />
            <span>{error}</span>
          </div>
        {/if}

        <!-- Live TCP Service & Gateway Reachability -->
        {#if diagnostic.endpoint_probe}
          {@const probe = diagnostic.endpoint_probe}
          <section class="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-4">
            <h4 class="m-0 mb-2.5 text-xs font-semibold tracking-wider text-muted-fg uppercase">
              {t('dns.tcpProbeTitle')}
            </h4>
            <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div
                class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
              >
                <div class="min-w-0">
                  <div class="text-[11px] font-medium text-muted-fg">
                    {t('dns.targetServiceLabel')}
                  </div>
                  <div class="truncate font-mono text-xs text-foreground">
                    {probe.target_address}
                  </div>
                </div>
                {#if probe.target_reachable}
                  <Badge variant="success" size="sm" dot>
                    {t('dns.targetReachable')}
                    {#if probe.target_latency_ms !== null && probe.target_latency_ms !== undefined}
                      ({probe.target_latency_ms} {t('common.ms')})
                    {/if}
                  </Badge>
                {:else}
                  <Badge variant="danger" size="sm" dot>{t('dns.targetUnreachable')}</Badge>
                {/if}
              </div>

              <div
                class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
              >
                <div class="min-w-0">
                  <div class="text-[11px] font-medium text-muted-fg">
                    {t('dns.gatewayListenerLabel')}
                  </div>
                  <div class="font-mono text-xs text-foreground">:80 / :443</div>
                </div>
                <div class="flex shrink-0 items-center gap-1.5">
                  <Badge variant={probe.gateway_http_reachable ? 'success' : 'neutral'} size="sm">
                    80 {probe.gateway_http_reachable
                      ? t('dns.listenerActive')
                      : t('dns.listenerDown')}
                  </Badge>
                  <Badge variant={probe.gateway_https_reachable ? 'success' : 'neutral'} size="sm">
                    443 {probe.gateway_https_reachable
                      ? t('dns.listenerActive')
                      : t('dns.listenerDown')}
                  </Badge>
                </div>
              </div>
            </div>
          </section>
        {/if}
        <!-- Findings & Remediation -->
        <section class="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-4">
          <h4 class="m-0 mb-2.5 text-xs font-semibold tracking-wider text-muted-fg uppercase">
            {t('dns.findings')}
          </h4>
          {#if diagnostic.issues.length === 0}
            <div class="flex items-center gap-2 py-1 text-[13px] text-success-fg">
              <Icon name="check-circle" size={17} />
              <span>
                {diagnostic.kind === 'public_fqdn' && !diagnostic.is_loopback
                  ? t('dns.noIssuesPublic')
                  : t('dns.noIssues')}
              </span>
            </div>
          {:else}
            <div class="flex flex-col gap-2.5">
              {#each diagnostic.issues as issue, issueIdx (issue.kind + '-' + issueIdx)}
                <div
                  class={cn(
                    'rounded-[var(--radius-sm)] border border-l-[3px] p-3',
                    issue.severity === 'info' && 'border-info-border border-l-info-fg bg-info-bg',
                    issue.severity === 'warning' &&
                      'border-warning-border border-l-warning-fg bg-warning-bg',
                    issue.severity === 'error' &&
                      'border-danger-border border-l-danger-fg bg-danger-bg'
                  )}
                >
                  <div class="flex flex-wrap items-center gap-2">
                    <Badge
                      variant={issue.severity === 'error'
                        ? 'danger'
                        : issue.severity === 'warning'
                          ? 'warning'
                          : 'info'}
                      size="sm"
                    >
                      {issue.severity === 'info'
                        ? t('dns.severityInfo')
                        : issue.severity === 'warning'
                          ? t('dns.severityWarning')
                          : t('dns.severityError')}
                    </Badge>
                    <span class="text-[13px] font-medium text-foreground">
                      {t(`dns.issue.${issue.kind}`)}
                    </span>
                  </div>
                  {#if issue.remediation_hint}
                    <div
                      class="mt-2 border-t border-dashed border-border-subtle pt-2 text-xs text-secondary-fg"
                    >
                      <span class="mr-1 font-semibold text-foreground">{t('dns.remediation')}</span>
                      <span>{t(`dns.remediation.${issue.kind}`)}</span>
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </section>

        <!-- Hosts File Inspection -->
        <section class="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-4">
          <div class="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
              {t('dns.hostsFile')}
            </h4>
            <Tooltip text={diagnostic.hosts_file.path} class="min-w-0 max-w-[320px]">
              <span class="truncate font-mono text-[11px] text-muted-fg">
                {diagnostic.hosts_file.path}
              </span>
            </Tooltip>
          </div>

          {#if diagnostic.kind === 'localhost'}
            <div
              class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg px-3 py-2 text-xs text-info-fg"
            >
              <Icon name="info" size={15} class="shrink-0" />
              <span>{t('dns.hostsNotNeeded')}</span>
            </div>
          {:else if diagnostic.hosts_file.matching_entries.length > 0}
            <div class="flex flex-col gap-1.5 text-xs">
              <div
                class="grid grid-cols-[1fr_1fr_60px] px-2.5 text-[11px] font-semibold text-muted-fg uppercase"
              >
                <span>{t('dns.ipAddress')}</span>
                <span>{t('dns.hostname')}</span>
                <span>{t('dns.lineNumber')}</span>
              </div>
              {#each diagnostic.hosts_file.matching_entries as entry (entry.line_number + '-' + entry.hostname)}
                <div
                  class="flex items-center justify-between gap-2 rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2.5 py-1.5"
                >
                  <div class="grid flex-1 grid-cols-[1fr_1fr_60px] items-center">
                    <span class="font-mono text-foreground">{entry.ip}</span>
                    <span class="font-mono text-foreground">{entry.hostname}</span>
                    <span class="font-mono text-muted-fg">#{entry.line_number}</span>
                  </div>
                  {#if entry.is_locops_managed}
                    <Badge variant="info" size="sm">{t('dns.hostsLocopsBadge')}</Badge>
                  {/if}
                </div>
              {/each}
              {#if hostsEligible && hasLocopsManagedHosts}
                <div class="pt-1">
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={isMutatingHosts}
                    onclick={handleRemoveManagedHosts}
                  >
                    <Icon name="trash" size={13} />
                    <span>{t('dns.hostsRemoveManagedBtn')}</span>
                  </Button>
                </div>
              {/if}
            </div>
          {:else if diagnostic.kind === 'public_fqdn'}
            <div
              class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg px-3 py-2 text-xs text-info-fg"
            >
              <Icon name="info" size={15} class="shrink-0" />
              <span>{t('dns.hostsNotNeededPublic')}</span>
            </div>
          {:else}
            <div
              class="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-warning-border bg-warning-bg px-3 py-2 text-xs text-warning-fg"
            >
              <div class="flex items-center gap-2">
                <Icon name="alert-triangle" size={15} class="shrink-0" />
                <span>{t('dns.hostsNoMatch')}</span>
              </div>
              {#if hostsEligible}
                <Button
                  variant="secondary"
                  size="sm"
                  loading={isMutatingHosts}
                  onclick={handleAddManagedHosts}
                >
                  <Icon name="plus" size={13} />
                  <span>{t('dns.hostsAddManagedBtn')}</span>
                </Button>
              {/if}
            </div>
          {/if}
        </section>

        <!-- Wire Records -->
        <section class="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-4">
          <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
              {t('dns.wireRecords')}
            </h4>
            {#if diagnostic.public_dns_via_doh}
              <Badge variant="info" size="sm" pill>DoH</Badge>
            {/if}
          </div>
          <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div class="flex flex-col gap-1.5">
              <span class="text-[11px] font-semibold text-muted-fg uppercase">A (IPv4)</span>
              {#if diagnostic.a_records.length > 0}
                <div class="flex flex-col gap-1">
                  {#each diagnostic.a_records as a (a)}
                    <code
                      class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-1 font-mono text-xs break-all text-foreground"
                    >
                      {a}
                    </code>
                  {/each}
                </div>
              {:else}
                <span class="text-xs text-muted-fg">—</span>
              {/if}
            </div>

            <div class="flex flex-col gap-1.5">
              <span class="text-[11px] font-semibold text-muted-fg uppercase">AAAA (IPv6)</span>
              {#if diagnostic.aaaa_records.length > 0}
                <div class="flex flex-col gap-1">
                  {#each diagnostic.aaaa_records as aaaa (aaaa)}
                    <code
                      class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-1 font-mono text-xs break-all text-foreground"
                    >
                      {aaaa}
                    </code>
                  {/each}
                </div>
              {:else}
                <span class="text-xs text-muted-fg">—</span>
              {/if}
            </div>

            <div class="flex flex-col gap-1.5">
              <span class="text-[11px] font-semibold text-muted-fg uppercase">CNAME</span>
              {#if diagnostic.cname_records.length > 0}
                <div class="flex flex-col gap-1">
                  {#each diagnostic.cname_records as cname (cname)}
                    <code
                      class="rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-1 font-mono text-xs break-all text-foreground"
                    >
                      {cname}
                    </code>
                  {/each}
                </div>
              {:else}
                <span class="text-xs text-muted-fg">—</span>
              {/if}
            </div>
          </div>
        </section>
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <div class="flex w-full items-center justify-between gap-3">
      <div class="flex items-center gap-2">
        <Button variant="secondary" size="sm" onclick={runDiagnostic} disabled={isDiagnosing}>
          <Icon name="refresh-cw" size={14} class={cn(isDiagnosing && 'animate-spin')} />
          <span>{isDiagnosing ? t('dns.diagnosing') : t('dns.recheck')}</span>
        </Button>

        <Button
          variant="outline"
          size="sm"
          testId="dns-open-full-diagnostics-btn"
          onclick={() => {
            onClose();
            navigationStore.navigateToDiagnostics({ domain });
          }}
        >
          <Icon name="activity" size={14} />
          <span>{t('diagnostics.openFullBtn')}</span>
        </Button>
      </div>

      <Button variant="primary" size="sm" onclick={onClose}>
        <span>{t('common.close')}</span>
      </Button>
    </div>
  {/snippet}
</Modal>
