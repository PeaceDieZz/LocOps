import { invoke } from '@tauri-apps/api/core';
import { formatAppError, formatProbeMessage, t } from '../i18n/localizationService.svelte';
import type {
  DiagnosticBundlePreview,
  DiagnosticExportOutcome,
  DiagnosticStageResult,
  NetworkDiagnosticReport,
  NetworkDiagnosticRequest,
} from '../../types/diagnostics';

export function buildInitialOpenStages(stages: DiagnosticStageResult[]): Record<string, boolean> {
  const map: Record<string, boolean> = {};
  for (const s of stages) {
    map[s.stage] = s.status === 'error' || s.status === 'warning';
  }
  return map;
}

function localizedProtocolLabel(report: NetworkDiagnosticReport): string {
  return report.tls_mode === 'Disabled' ? ':80' : ':443';
}

export function formatDiagnosticStageSummary(
  stage: DiagnosticStageResult,
  report: NetworkDiagnosticReport
): string {
  const d = stage.details;
  const ms = stage.latency_ms ?? 0;

  switch (stage.summary_code) {
    case 'dns.ok':
      return t('diagnostics.summary.dns.ok', { ms });
    case 'dns.okPublic':
      return t('diagnostics.summary.dns.okPublic', { ms });
    case 'dns.warning':
      return t('diagnostics.summary.dns.warning', { ms });
    case 'dns.missingHosts':
      return t('diagnostics.summary.dns.missingHosts', { domain: report.domain });
    case 'dns.externalMismatch':
      return t('diagnostics.summary.dns.externalMismatch', { domain: report.domain });
    case 'dns.unresolved':
      return t('diagnostics.summary.dns.unresolved', { domain: report.domain });
    case 'dns.error':
      return t('diagnostics.summary.dns.error', { error: d.error ?? stage.summary });
    case 'gateway.ok':
      return t('diagnostics.summary.gateway.ok');
    case 'gateway.stopped':
      return t('diagnostics.summary.gateway.stopped');
    case 'gateway.notInstalled':
      return t('diagnostics.summary.gateway.notInstalled');
    case 'gateway.routeInactive':
      return t('diagnostics.summary.gateway.routeInactive');
    case 'gateway.adminUnavailable':
      return t('diagnostics.summary.gateway.adminUnavailable');
    case 'firewall.ok':
      return t('diagnostics.summary.firewall.ok');
    case 'firewall.localLoopbackOk':
      return t('diagnostics.summary.firewall.localLoopbackOk');
    case 'firewall.unconfigured':
      return t('diagnostics.summary.firewall.unconfigured');
    case 'firewall.blocked':
      return t('diagnostics.summary.firewall.blocked');
    case 'firewall.skipped':
      return t('diagnostics.summary.firewall.skipped');
    case 'tcp.ok':
      return t('diagnostics.summary.tcp.ok', { port: localizedProtocolLabel(report) });
    case 'tcp.listenerDown':
      return t('diagnostics.summary.tcp.listenerDown', { port: localizedProtocolLabel(report) });
    case 'tls.ok':
      return t('diagnostics.summary.tls.ok', {
        version: d.version ?? 'TLS',
        cn: d.subject_cn ?? report.domain,
      });
    case 'tls.skippedHttpOnly':
      return t('diagnostics.summary.tls.skippedHttpOnly');
    case 'tls.handshakeFailed':
      return t('diagnostics.summary.tls.handshakeFailed');
    case 'tls.expired':
      return t('diagnostics.summary.tls.expired');
    case 'tls.hostnameMismatch':
      return t('diagnostics.summary.tls.hostnameMismatch', { domain: report.domain });
    case 'tls.untrustedLocalCa':
      return t('diagnostics.summary.tls.untrustedLocalCa');
    case 'tls.untrustedRoot':
      return t('diagnostics.summary.tls.untrustedRoot');
    case 'tls.notRun':
      return t('diagnostics.summary.tls.notRun');
    case 'http.ok':
      return t('diagnostics.summary.http.ok', {
        method: d.method ?? 'HEAD',
        scheme: (d.scheme ?? 'http').toUpperCase(),
        code: d.status_code ?? '200',
        ms,
      });
    case 'http.clientStatus':
      return t('diagnostics.summary.http.clientStatus', { code: d.status_code ?? '4xx' });
    case 'http.serverError':
      return t('diagnostics.summary.http.serverError', {
        method: d.method ?? 'HEAD',
        scheme: (d.scheme ?? 'http').toUpperCase(),
        code: d.status_code ?? '5xx',
      });
    case 'http.requestFailed':
      return t('diagnostics.summary.http.requestFailed');
    case 'http.skipped':
      return t('diagnostics.summary.http.skipped');
    case 'http.skippedTlsFailed':
      return t('diagnostics.summary.http.skippedTlsFailed');
    case 'backend.ok':
      return t('diagnostics.summary.backend.ok', { target: d.target ?? '', ms });
    case 'backend.unreachable':
      return t('diagnostics.summary.backend.unreachable', { target: d.target ?? '' });
    case 'backend.none':
      return t('diagnostics.summary.backend.none');
    default:
      return stage.summary;
  }
}

export function formatDiagnosticDetailKey(key: string): string {
  const trKey = `diagnostics.detail.${key}`;
  const translated = t(trKey);
  return translated === trKey ? key : translated;
}

export function formatDiagnosticDetailValue(
  key: string,
  value: string,
  stage?: DiagnosticStageResult
): string {
  if (value === 'true') return t('common.yes');
  if (value === 'false') return t('common.no');

  if (key === 'port_80' || key === 'port_443') {
    if (value === 'open') return t('diagnostics.value.port_open');
    if (value === 'blocked') return t('diagnostics.value.port_blocked');
    if (value === 'not_configured') return t('diagnostics.value.port_not_configured');
    if (value === 'unknown') return t('diagnostics.value.port_unknown');
  }

  if (key === 'query_status') {
    if (value === 'Resolved') return t('diagnostics.value.dns_resolved');
    if (value === 'NxDomain' || value === 'NoRecords' || value === 'NotFound') {
      return t('diagnostics.value.dns_not_found');
    }
    if (value === 'Timeout') return t('diagnostics.value.dns_timeout');
    if (value === 'ServerFailure' || value === 'NetworkError' || value === 'Error') {
      return t('diagnostics.value.dns_error');
    }
  }

  if (key === 'domain_kind') {
    if (value === 'localhost') return t('dns.kindLocalhost');
    if (value === 'local_tld') return t('dns.kindLocalTld');
    if (value === 'public_fqdn') return t('dns.kindPublicFqdn');
  }

  if (key === 'resolved_via' && value === 'doh') {
    return 'DoH (HTTPS)';
  }

  if (key === 'message') {
    const isReachable = stage?.details.reachable === 'true';
    return formatProbeMessage({
      is_reachable: isReachable,
      latency_ms: stage?.latency_ms ?? null,
      message: value,
    });
  }

  return value;
}

class DiagnosticsService {
  activeReport = $state<NetworkDiagnosticReport | null>(null);
  openStageMap = $state<Record<string, boolean>>({});
  isRunning = $state(false);
  isPreviewLoading = $state(false);
  isExporting = $state(false);
  includeLogs = $state(true);
  bundlePreview = $state<DiagnosticBundlePreview | null>(null);
  error = $state<string | null>(null);

  async runNetworkDiagnostics(request: NetworkDiagnosticRequest): Promise<NetworkDiagnosticReport> {
    this.isRunning = true;
    this.error = null;
    try {
      const report = await invoke<NetworkDiagnosticReport>('diagnostics_run_network', { request });
      // Initialize openStageMap synchronously BEFORE assigning activeReport so UI never renders
      // a <Collapsible> with an undefined entry in openStageMap.
      this.openStageMap = buildInitialOpenStages(report.stages);
      this.activeReport = report;
      this.bundlePreview = null;
      return report;
    } catch (err: unknown) {
      this.error = formatAppError(err);
      throw err;
    } finally {
      this.isRunning = false;
    }
  }

  setStageOpen(stage: string, open: boolean): void {
    this.openStageMap = { ...this.openStageMap, [stage]: open };
  }

  async buildRedactedPreview(
    report: NetworkDiagnosticReport,
    includeLogs = this.includeLogs
  ): Promise<DiagnosticBundlePreview> {
    this.isPreviewLoading = true;
    try {
      const preview = await invoke<DiagnosticBundlePreview>('diagnostics_build_redacted_bundle', {
        report,
        includeLogs,
      });
      this.bundlePreview = preview;
      return preview;
    } finally {
      this.isPreviewLoading = false;
    }
  }

  async exportBundleFile(
    report: NetworkDiagnosticReport,
    includeLogs = this.includeLogs
  ): Promise<DiagnosticExportOutcome | null> {
    this.isExporting = true;
    try {
      return await invoke<DiagnosticExportOutcome | null>('diagnostics_export_bundle_file', {
        report,
        includeLogs,
      });
    } finally {
      this.isExporting = false;
    }
  }

  clear(): void {
    this.activeReport = null;
    this.openStageMap = {};
    this.bundlePreview = null;
    this.error = null;
  }
}

export const diagnosticsService = new DiagnosticsService();
