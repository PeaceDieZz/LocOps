<script lang="ts">
  import { untrack } from 'svelte';
  import { t, formatAppError, formatProbeMessage } from '../i18n/localizationService.svelte';
  import { Button, Checkbox, Icon, Modal, Select, Switch, Tooltip, cn } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import { domainService } from '../domains/domainService.svelte';
  import { isLocalDomain, routeService, serializeTlsMode } from './routeService.svelte';
  import { certificateService } from '../certificates/certificateService.svelte';
  import { firewallService } from '../firewall/firewallService.svelte';
  import { projectService } from '../projects/projectService.svelte';
  import type { CertificateMetadata } from '../../types/certificate';
  import type { HeaderRule, Route, RouteDraft, TlsMode } from '../../types/route';
  import { isEligibleForManagedHosts, type Project } from '../../types/domain';

  interface Props {
    open?: boolean;
    routeToEdit?: Route | null;
    initialDraft?: RouteDraft | null;
    onsaved?: (route: Route) => void;
    onclose?: () => void;
  }

  let {
    open = $bindable(false),
    routeToEdit = null,
    initialDraft = null,
    onsaved,
    onclose,
  }: Props = $props();

  let projects = $state<Project[]>([]);
  let selectedProjectId = $state('');
  let domain = $state('');
  let targetHost = $state('127.0.0.1');
  let targetPort = $state(3000);
  let tlsMode = $state<TlsMode>('Auto');
  let websocketSupport = $state(true);
  let customHeaders = $state<HeaderRule[]>([]);
  let autoApply = $state(true);
  let openCustomPort = $state(false);
  let customPort = $state(8080);
  let addManagedHosts = $state(false);

  let isSubmitting = $state(false);
  let isOpeningGatewayPorts = $state(false);
  let isProbing = $state(false);
  let probeOutcome = $state<{ reachable: boolean; latency: number | null; message: string } | null>(
    null
  );
  let validationError = $state<string | null>(null);
  let lastInitKey = '';
  let tlsManuallyChanged = $state(false);

  const isEditing = $derived(routeToEdit !== null);
  const domainIsLocal = $derived(isLocalDomain(domain));
  const domainEligibleForHosts = $derived(isEligibleForManagedHosts(domain));

  function certMatchesDomain(cert: CertificateMetadata, rawDomain: string): boolean {
    const clean = rawDomain.trim().toLowerCase();
    if (!clean) return false;
    if (cert.subject_cn.trim().toLowerCase() === clean) return true;
    for (const san of cert.sans) {
      const sanClean = san.trim().toLowerCase();
      if (sanClean === clean) return true;
      if (sanClean.startsWith('*.')) {
        const suffix = sanClean.slice(2);
        if (clean.endsWith(`.${suffix}`)) {
          const prefix = clean.slice(0, clean.length - suffix.length - 1);
          if (prefix.length > 0 && !prefix.includes('.')) {
            return true;
          }
        }
      }
    }
    return false;
  }

  const customImportedCerts = $derived(
    certificateService.certificates.filter((c) => c.source === 'custom_imported')
  );
  const matchedCustomCert = $derived(
    tlsMode === 'CustomCert' && domain.trim().length > 0
      ? (customImportedCerts.find((c) => certMatchesDomain(c, domain)) ?? null)
      : null
  );

  const projectItems = $derived(projects.map((p) => ({ value: p.id, label: p.name })));

  const tlsItems = $derived([
    {
      value: 'Auto',
      label: t('routes.tlsAutoOption'),
      disabled: domainIsLocal,
      description: domainIsLocal ? t('routes.tlsAutoPublicOnlyDesc') : undefined,
    },
    { value: 'InternalCa', label: t('routes.tlsInternalOption') },
    { value: 'CustomCert', label: t('routes.tlsCustomOption') },
    { value: 'Disabled', label: t('routes.tlsDisabledOption') },
  ]);

  const headerDirectionItems = $derived([
    { value: 'request', label: t('routes.headerDirectionRequest') },
    { value: 'response', label: t('routes.headerDirectionResponse') },
  ]);

  $effect(() => {
    if (!open) {
      lastInitKey = '';
      return;
    }

    const editRoute = routeToEdit;
    const draft = editRoute ? null : initialDraft;
    const initKey = editRoute
      ? editRoute.id
      : draft
        ? `draft:${draft.domain}:${draft.targetHost}:${draft.targetPort}:${draft.sourceLabel ?? ''}`
        : '__new__';
    if (initKey === lastInitKey) {
      return;
    }
    lastInitKey = initKey;

    untrack(() => {
      void loadProjects(draft?.preferredProjectName ?? null);
      void firewallService.init();
      void certificateService.loadCertificates();
      if (editRoute) {
        selectedProjectId = editRoute.project_id;
        domain = editRoute.domain;
        targetHost = editRoute.target.host;
        targetPort = editRoute.target.port;
        tlsMode = editRoute.tls_mode;
        websocketSupport = editRoute.websocket_support;
        customHeaders = JSON.parse(JSON.stringify(editRoute.custom_headers || []));
        autoApply = editRoute.status === 'Active';
        const existingFwRule = firewallService.managedRules.find((r) => r.routeId === editRoute.id);
        if (existingFwRule) {
          openCustomPort = true;
          customPort = existingFwRule.port;
        } else {
          openCustomPort = false;
          customPort = 8080;
        }
        addManagedHosts = false;
        probeOutcome = null;
      } else if (draft) {
        domain = draft.domain;
        targetHost = draft.targetHost;
        targetPort = draft.targetPort;
        tlsMode = draft.tlsMode;
        websocketSupport = true;
        customHeaders = [];
        autoApply = true;
        openCustomPort = false;
        customPort = 8080;
        addManagedHosts = false;
        probeOutcome = draft.initialProbe
          ? {
              reachable: draft.initialProbe.is_reachable,
              latency: draft.initialProbe.latency_ms,
              message: formatProbeMessage(draft.initialProbe),
            }
          : null;
      } else {
        domain = '';
        targetHost = '127.0.0.1';
        targetPort = 3000;
        tlsMode = 'Auto';
        websocketSupport = true;
        customHeaders = [];
        autoApply = true;
        openCustomPort = false;
        customPort = 8080;
        addManagedHosts = false;
        probeOutcome = null;
      }
      validationError = null;
      tlsManuallyChanged = false;
    });
  });

  $effect(() => {
    if (!open) return;
    const local = domainIsLocal;
    const hasText = domain.trim().length > 0;
    untrack(() => {
      if (local && tlsMode === 'Auto') {
        tlsMode = 'InternalCa';
      } else if (
        !isEditing &&
        hasText &&
        !local &&
        !tlsManuallyChanged &&
        tlsMode === 'InternalCa'
      ) {
        tlsMode = 'Auto';
      }
    });
  });

  async function handleOpenGatewayPorts(): Promise<void> {
    isOpeningGatewayPorts = true;
    try {
      await firewallService.openGatewayPorts();
      notificationService.success(t('ports.toast.gateway_opened'));
    } catch (err: unknown) {
      notificationService.error(t('routes.error.operationFailed'), formatAppError(err));
    } finally {
      isOpeningGatewayPorts = false;
    }
  }

  async function loadProjects(preferredProjectName: string | null = null): Promise<void> {
    try {
      projects = await projectService.listProjects();
      if (preferredProjectName) {
        const needle = preferredProjectName.trim().toLowerCase();
        const matched = projects.find((p) => p.name.trim().toLowerCase() === needle);
        if (matched) {
          selectedProjectId = matched.id;
          return;
        }
      }
      if (projects[0] && !selectedProjectId) {
        selectedProjectId = projects[0].id;
      }
    } catch (e) {
      console.error('Failed to load projects:', e);
    }
  }

  async function ensureProject(): Promise<string> {
    if (selectedProjectId) return selectedProjectId;
    if (projects[0]) return projects[0].id;

    const created = await projectService.createProject({
      name: t('projects.defaultWorkspaceName'),
      rootPath: null,
    });
    projects.push(created);
    selectedProjectId = created.id;
    return created.id;
  }

  function appendSuffix(suffix: string): void {
    const raw = domain.trim().replace(/\.(test|localhost|local|internal|lan|home\.arpa)$/, '');
    domain = `${raw || 'app'}.${suffix}`;
  }

  async function tryApplyManagedHosts(cleanDomain: string): Promise<void> {
    if (!addManagedHosts || !isEligibleForManagedHosts(cleanDomain)) return;
    try {
      const res = await domainService.upsertManagedHostsEntry(cleanDomain);
      if (res.status.kind === 'added') {
        notificationService.success(t('routes.toast.hostsAdded', { domain: cleanDomain }));
      } else if (
        res.status.kind === 'already_managed' ||
        res.status.kind === 'already_exists_external_loopback'
      ) {
        notificationService.info(t('routes.toast.hostsAlreadyExists', { domain: cleanDomain }));
      } else if (res.status.kind === 'conflict_external_ip') {
        notificationService.warning(
          t('routes.toast.hostsConflict', {
            domain: cleanDomain,
            ip: res.status.existing_ip,
            line: res.status.line_number,
          })
        );
      }
    } catch (hostsErr: unknown) {
      notificationService.warning(
        t('routes.toast.hostsActionWarning', {
          domain: cleanDomain,
          reason: formatAppError(hostsErr),
        })
      );
    }
  }

  async function handleProbe(): Promise<void> {
    if (!targetHost.trim() || !targetPort || targetPort <= 0 || targetPort > 65535) {
      validationError = t('routes.validationHostPort');
      return;
    }
    validationError = null;
    isProbing = true;
    try {
      const result = await routeService.probeBackend(targetHost.trim(), targetPort, 1200);
      probeOutcome = {
        reachable: result.is_reachable,
        latency: result.latency_ms,
        message: formatProbeMessage(result),
      };
    } finally {
      isProbing = false;
    }
  }

  function addHeader(): void {
    customHeaders.push({
      name: '',
      value: '',
      direction: 'request',
    });
  }

  function removeHeader(index: number): void {
    customHeaders = customHeaders.filter((_, idx) => idx !== index);
  }

  async function handleSave(): Promise<void> {
    const cleanDomain = domain.trim().toLowerCase();
    if (!cleanDomain) {
      validationError = t('routes.validationDomainEmpty');
      return;
    }

    if (cleanDomain.includes('/') || cleanDomain.includes(' ') || cleanDomain.includes(':')) {
      validationError = t('routes.validationDomainFormat');
      return;
    }

    if (!targetHost.trim() || !targetPort || targetPort <= 0 || targetPort > 65535) {
      validationError = t('routes.validationPortRange');
      return;
    }

    const validHeaders = customHeaders.filter(
      (h) => h.name.trim().length > 0 && h.value.trim().length > 0
    );

    isSubmitting = true;
    validationError = null;

    try {
      const projectId = await ensureProject();

      if (isEditing && routeToEdit) {
        const updated = await routeService.updateRoute({
          id: routeToEdit.id,
          projectId,
          domain: cleanDomain,
          targetHost: targetHost.trim(),
          targetPort,
          tlsMode: serializeTlsMode(tlsMode),
          websocketSupport,
          customHeaders: validHeaders,
          autoApply,
        });
        notificationService.success(t('routes.updatedTitle'), cleanDomain);
        if (
          openCustomPort &&
          customPort > 0 &&
          customPort <= 65535 &&
          customPort !== 80 &&
          customPort !== 443
        ) {
          try {
            await firewallService.applyRule({
              ruleId: `route-${routeToEdit.id}-${customPort}`,
              displayName: `Route ${cleanDomain}:${customPort}`,
              direction: 'Inbound',
              action: 'Allow',
              protocol: 'TCP',
              port: customPort,
              remoteIps: [],
              routeId: routeToEdit.id,
            });
          } catch (fwErr) {
            console.warn('Firewall rule application warning:', fwErr);
          }
        }
        onsaved?.(updated);
        await tryApplyManagedHosts(cleanDomain);
      } else {
        const created = await routeService.createRoute({
          projectId,
          domain: cleanDomain,
          targetHost: targetHost.trim(),
          targetPort,
          tlsMode: serializeTlsMode(tlsMode),
          websocketSupport,
          customHeaders: validHeaders,
          autoApply,
        });
        notificationService.success(
          t('routes.createdTitle'),
          cleanDomain,
          notificationService.settings.notify_project_events
        );
        if (
          openCustomPort &&
          customPort > 0 &&
          customPort <= 65535 &&
          customPort !== 80 &&
          customPort !== 443
        ) {
          try {
            await firewallService.applyRule({
              ruleId: `route-${created.id}-${customPort}`,
              displayName: `Route ${cleanDomain}:${customPort}`,
              direction: 'Inbound',
              action: 'Allow',
              protocol: 'TCP',
              port: customPort,
              remoteIps: [],
              routeId: created.id,
            });
          } catch (fwErr) {
            console.warn('Firewall rule application warning:', fwErr);
          }
        }
        onsaved?.(created);
        await tryApplyManagedHosts(cleanDomain);
      }

      open = false;
    } catch (e: unknown) {
      const msg = formatAppError(e);
      validationError = msg;
      notificationService.error(t('routes.saveFailed'), msg);
    } finally {
      isSubmitting = false;
    }
  }

  function handleCancel(): void {
    open = false;
    onclose?.();
  }
</script>

<Modal
  bind:open
  title={isEditing ? t('routes.editTitle') : t('routes.addTitle')}
  description={t('routes.modalDesc')}
  size="lg"
>
  <div class="flex flex-col gap-4">
    {#if validationError}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3.5 py-2.5 text-xs text-danger-fg"
      >
        <Icon name="alert-circle" size={15} class="shrink-0" />
        <span>{validationError}</span>
      </div>
    {/if}

    {#if !isEditing && initialDraft?.sourceLabel}
      <div
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3.5 py-2 text-xs text-secondary-fg"
      >
        <Icon name="container" size={14} class="shrink-0 text-accent" />
        <span class="font-medium text-foreground">{initialDraft.sourceLabel}</span>
      </div>
    {/if}

    {#if !isEditing && initialDraft?.cautionNotice}
      <div
        class={cn(
          'flex items-start gap-2 rounded-[var(--radius-sm)] border px-3.5 py-2 text-xs',
          initialDraft.cautionVariant === 'info'
            ? 'border-border-subtle bg-surface text-secondary-fg'
            : 'border-warning-border bg-warning-bg text-warning-fg'
        )}
      >
        <Icon
          name={initialDraft.cautionVariant === 'info' ? 'info' : 'alert-triangle'}
          size={14}
          class={cn('mt-0.5 shrink-0', initialDraft.cautionVariant === 'info' && 'text-accent')}
        />
        <span>{initialDraft.cautionNotice}</span>
      </div>
    {/if}

    <!-- Project Selection -->
    <div class="flex flex-col gap-1.5">
      <label for="project-select" class="text-xs font-medium text-secondary-fg">
        {t('routes.projectLabel')}
      </label>
      {#if projects.length > 0}
        <Select id="project-select" items={projectItems} bind:value={selectedProjectId} />
      {:else}
        <div
          class="rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2 text-xs text-secondary-fg"
        >
          <span>
            {t('routes.autoWorkspaceHint')}
            <strong>{t('projects.defaultWorkspaceName')}</strong>
          </span>
        </div>
      {/if}
    </div>

    <!-- Domain Name with Pills -->
    <div class="flex flex-col gap-1.5">
      <label for="domain-input" class="text-xs font-medium text-secondary-fg">
        {t('routes.domainLabel')}
        <span class="text-danger-fg">*</span>
      </label>
      <div class="flex flex-col gap-2 sm:flex-row sm:items-center">
        <input
          id="domain-input"
          type="text"
          bind:value={domain}
          placeholder={t('routes.domainPlaceholder')}
          class="h-[var(--density-control-height)] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-3 font-mono text-[13px] text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle"
        />
        <div class="flex shrink-0 items-center gap-1">
          {#each ['test', 'localhost', 'local'] as suffix (suffix)}
            <button
              type="button"
              onclick={() => appendSuffix(suffix)}
              class="h-7 rounded-[var(--radius-xs)] border border-border bg-surface px-2 font-mono text-[11px] font-medium text-secondary-fg transition-colors hover:border-border-hover hover:bg-surface-hover hover:text-foreground"
            >
              .{suffix}
            </button>
          {/each}
        </div>
      </div>
      {#if domainEligibleForHosts}
        <div
          class="flex flex-col gap-1 rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2.5"
        >
          <Checkbox
            bind:checked={addManagedHosts}
            label={t('routes.addManagedHostsCheck', { domain: domain.trim().toLowerCase() })}
          />
          <p class="m-0 pl-6 text-[11px] leading-snug text-muted-fg">
            {t('routes.addManagedHostsHint')}
          </p>
        </div>
      {/if}
    </div>

    <!-- Upstream Target with Probe Button -->
    <div class="flex flex-col gap-2">
      <label for="upstream-host" class="text-xs font-medium text-secondary-fg">
        {t('routes.upstreamLabel')}
        <span class="text-danger-fg">*</span>
      </label>
      <div class="flex flex-wrap items-center gap-2 sm:flex-nowrap">
        <input
          id="upstream-host"
          type="text"
          bind:value={targetHost}
          placeholder="127.0.0.1"
          class="h-[var(--density-control-height)] min-w-[140px] flex-1 rounded-[var(--radius-sm)] border border-border bg-background px-3 font-mono text-[13px] text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle"
        />
        <span class="font-mono text-sm font-semibold text-muted-fg">:</span>
        <input
          type="number"
          bind:value={targetPort}
          min="1"
          max="65535"
          placeholder="3000"
          class="h-[var(--density-control-height)] w-24 shrink-0 rounded-[var(--radius-sm)] border border-border bg-background px-3 font-mono text-[13px] text-foreground tabular-nums focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent-subtle"
        />
        <Button variant="secondary" size="md" loading={isProbing} onclick={handleProbe}>
          {#if !isProbing}
            <Icon name="clock" size={14} />
          {/if}
          <span>{t('routes.probeButton')}</span>
        </Button>
      </div>

      {#if probeOutcome}
        <div
          class={cn(
            'inline-flex w-fit items-center gap-2 rounded-[var(--radius-sm)] border px-2.5 py-1.5 text-xs font-medium',
            probeOutcome.reachable
              ? 'border-success-border bg-success-bg text-success-fg'
              : 'border-danger-border bg-danger-bg text-danger-fg'
          )}
        >
          <span
            class={cn(
              'size-1.5 rounded-full',
              probeOutcome.reachable ? 'bg-success-fg' : 'bg-danger-fg'
            )}
          ></span>
          <span>{probeOutcome.message}</span>
        </div>
      {/if}

      <div class="flex items-center gap-1.5 text-xs text-muted-fg">
        <Icon name="lock" size={12} class="shrink-0" />
        <span>{t('routes.targetPortNotice')}</span>
      </div>
    </div>

    <!-- Firewall Gateway & Custom Inbound Section -->
    <div
      class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5"
    >
      <div
        class={cn(
          'flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-sm)] border px-3 py-2 text-xs',
          firewallService.gatewayPorts.port80Open && firewallService.gatewayPorts.port443Open
            ? 'border-success-border bg-success-bg text-success-fg'
            : 'border-warning-border bg-warning-bg text-warning-fg'
        )}
      >
        <div class="flex items-center gap-2">
          <Icon name="shield" size={14} class="shrink-0" />
          <span class="font-medium">
            {firewallService.gatewayPorts.port80Open && firewallService.gatewayPorts.port443Open
              ? t('routes.gatewayPortsNoticeOpen')
              : t('routes.gatewayPortsNoticeClosed')}
          </span>
        </div>
        {#if !firewallService.gatewayPorts.port80Open || !firewallService.gatewayPorts.port443Open}
          <Button
            variant="secondary"
            size="sm"
            onclick={handleOpenGatewayPorts}
            disabled={isOpeningGatewayPorts}
          >
            {t('routes.openGatewayPortsBtn')}
          </Button>
        {/if}
      </div>

      <div class="flex flex-col gap-2.5">
        <Checkbox bind:checked={openCustomPort} label={t('routes.customInboundPortCheck')} />
        {#if openCustomPort}
          <div class="flex flex-wrap items-center gap-3 pl-6">
            <div class="flex items-center gap-2">
              <label for="custom-route-port" class="text-xs font-medium text-secondary-fg">
                {t('firewall.field.port')}:
              </label>
              <input
                id="custom-route-port"
                type="number"
                min="1"
                max="65535"
                bind:value={customPort}
                class="h-[var(--density-control-height-sm)] w-24 rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground tabular-nums focus:border-accent focus:outline-none"
              />
            </div>
            <p class="m-0 text-xs text-muted-fg">{t('routes.customInboundPortHint')}</p>
          </div>
        {/if}
      </div>
    </div>

    <!-- TLS Mode & WebSocket Support -->
    <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div class="flex flex-col gap-1.5">
        <label for="tls-select" class="text-xs font-medium text-secondary-fg">
          {t('routes.tlsLabel')}
        </label>
        <Select
          id="tls-select"
          items={tlsItems}
          value={tlsMode}
          onchange={(next) => {
            tlsManuallyChanged = true;
            tlsMode = next as TlsMode;
          }}
        />
        {#if tlsMode === 'CustomCert'}
          {#if matchedCustomCert}
            <div
              class="mt-1 flex items-start gap-2 rounded-[var(--radius-sm)] border border-success-border bg-success-bg px-2.5 py-2 text-[11px] leading-snug text-success-fg"
            >
              <Icon name="lock" size={13} class="mt-0.5 shrink-0" />
              <div class="flex min-w-0 flex-col gap-0.5">
                <span class="font-medium">
                  {t('routes.tlsCustomMatched', { cn: matchedCustomCert.subject_cn })}
                </span>
                {#if matchedCustomCert.sans.length > 0}
                  <span class="truncate font-mono text-[10px] opacity-85">
                    {matchedCustomCert.sans.slice(0, 4).join(', ')}
                  </span>
                {/if}
              </div>
            </div>
          {:else if domain.trim().length > 0}
            <div
              class="mt-1 flex items-start gap-2 rounded-[var(--radius-sm)] border border-warning-border bg-warning-bg px-2.5 py-2 text-[11px] leading-snug text-warning-fg"
            >
              <Icon name="alert-triangle" size={13} class="mt-0.5 shrink-0" />
              <div class="flex min-w-0 flex-col gap-0.5">
                <span>
                  {t('routes.tlsCustomNoMatch', { domain: domain.trim().toLowerCase() })}
                </span>
                {#if customImportedCerts.length > 0}
                  <span class="font-mono text-[10px] opacity-85">
                    {t('routes.tlsCustomAvailableCerts', {
                      list: customImportedCerts.map((c) => c.subject_cn).join(', '),
                    })}
                  </span>
                {/if}
              </div>
            </div>
          {:else}
            <span class="text-[11px] leading-snug text-muted-fg">
              {t('routes.tlsCustomAutoMatchHint')}
            </span>
          {/if}
        {:else if domainIsLocal}
          <span class="text-[11px] leading-snug text-muted-fg">
            {t('routes.tlsLocalAutoHint')}
          </span>
        {/if}
      </div>

      <div class="flex flex-col justify-center gap-1.5">
        <span class="text-xs font-medium text-secondary-fg">{t('routes.websocketLabel')}</span>
        <div class="flex items-center gap-2.5">
          <Switch ariaLabel={t('routes.websocketLabel')} bind:checked={websocketSupport} />
          <span class="text-xs text-muted-fg">{t('routes.websocketCaption')}</span>
        </div>
      </div>
    </div>

    <!-- Custom Headers Section -->
    <div
      class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5"
    >
      <div class="flex items-center justify-between gap-2">
        <div>
          <h4 class="m-0 text-xs font-semibold text-foreground">{t('routes.headersTitle')}</h4>
          <p class="m-0 text-xs text-muted-fg">{t('routes.headersSubtitle')}</p>
        </div>
        <Button variant="outline" size="sm" onclick={addHeader}>
          <Icon name="plus" size={13} />
          <span>{t('routes.addHeader')}</span>
        </Button>
      </div>

      {#if customHeaders.length > 0}
        <div class="flex flex-col gap-2 pt-1">
          {#each customHeaders as header, idx (idx)}
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-[120px_1fr_1fr_auto] sm:items-center">
              <Select
                size="sm"
                items={headerDirectionItems}
                value={header.direction}
                onchange={(next) => {
                  header.direction = next as HeaderRule['direction'];
                }}
              />
              <input
                type="text"
                bind:value={header.name}
                placeholder="X-Custom-Header"
                class="h-[var(--density-control-height-sm)] rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
              />
              <input
                type="text"
                bind:value={header.value}
                placeholder={t('routes.headerValuePlaceholder')}
                class="h-[var(--density-control-height-sm)] rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
              />
              <Tooltip text={t('routes.removeHeaderTitle')}>
                <Button
                  variant="ghost"
                  size="icon"
                  ariaLabel={t('routes.removeHeaderTitle')}
                  onclick={() => removeHeader(idx)}
                >
                  <Icon name="trash" size={13} class="text-danger-fg" />
                </Button>
              </Tooltip>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <!-- Auto Apply to Caddy -->
    <div
      class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-3.5 py-3"
    >
      <Switch ariaLabel={t('routes.autoApply')} bind:checked={autoApply} />
      <div class="flex flex-col gap-0.5">
        <span class="text-[13px] font-medium text-foreground">{t('routes.autoApply')}</span>
        <p class="m-0 text-xs text-muted-fg">{t('routes.autoApplyHint')}</p>
      </div>
    </div>
  </div>

  {#snippet footer()}
    <Button variant="secondary" size="md" onclick={handleCancel} disabled={isSubmitting}>
      {t('common.cancel')}
    </Button>
    <Button
      variant="primary"
      size="md"
      loading={isSubmitting}
      onclick={handleSave}
      disabled={isSubmitting || !domain.trim()}
    >
      {isEditing ? t('common.save') : t('routes.createButton')}
    </Button>
  {/snippet}
</Modal>
