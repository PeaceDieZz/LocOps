import { beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { render } from 'svelte/server';
import NetworkDiagnosticsPanel from '../src/shared/diagnostics/NetworkDiagnosticsPanel.svelte';
import {
  diagnosticsService,
  formatDiagnosticDetailKey,
  formatDiagnosticDetailValue,
  formatDiagnosticStageSummary,
} from '../src/shared/diagnostics/diagnosticsService.svelte';
import { NavigationState } from '../src/shared/layout/navigation.svelte';
import { enUS } from '../src/shared/i18n/locales/en-US';
import { t } from '../src/shared/i18n/localizationService.svelte';
import type { NetworkDiagnosticReport, RootCauseCode } from '../src/types/diagnostics';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

function sampleReport(): NetworkDiagnosticReport {
  return {
    id: 'diag-1',
    checked_at_epoch_s: 1_700_000_000,
    domain: 'app.localhost',
    route_id: 'r1',
    domain_kind: 'localhost',
    tls_mode: 'InternalCa',
    overall_status: 'healthy',
    root_cause_code: 'all_healthy',
    root_cause_summary: 'All checks passed',
    remediation_codes: [],
    stages: [
      {
        stage: 'dns',
        status: 'healthy',
        latency_ms: 2,
        summary_code: 'dns.ok',
        summary: 'Resolved locally',
        details: { a_records: '127.0.0.1' },
        remediation_codes: [],
      },
      {
        stage: 'tls',
        status: 'healthy',
        latency_ms: 5,
        summary_code: 'tls.ok',
        summary: 'TLSv1.3 verified',
        details: { version: 'TLSv1.3' },
        remediation_codes: [],
      },
    ],
    gateway_snapshot: {
      is_installed: true,
      is_running: true,
      admin_api_reachable: true,
      version: 'v2.8.4',
      route_configured: true,
      route_active: true,
    },
    firewall_snapshot: {
      port80_state: 'open',
      port443_state: 'open',
      external_blocking_rules: [],
      route_custom_ports_blocked: [],
      inspected: true,
      details: 'Open',
    },
    total_duration_ms: 19,
  };
}

describe('Network Diagnostics Contracts & Service (LOC-0060)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    diagnosticsService.clear();
  });

  it('invokes diagnostics_run_network, clears stale bundle preview, and populates activeReport', async () => {
    const mockReport = sampleReport();
    diagnosticsService.bundlePreview = {
      jsonContent: '{}',
      byteSize: 2,
      redactionsCount: 0,
      includesLogs: false,
      suggestedFilename: 'old.json',
    };
    vi.mocked(invoke).mockResolvedValueOnce(mockReport);

    const res = await diagnosticsService.runNetworkDiagnostics({ routeId: 'r1' });
    expect(res.domain).toBe('app.localhost');
    expect(diagnosticsService.activeReport?.root_cause_code).toBe('all_healthy');
    expect(diagnosticsService.bundlePreview).toBeNull();
    expect(diagnosticsService.error).toBeNull();
    expect(diagnosticsService.isRunning).toBe(false);
    expect(invoke).toHaveBeenCalledWith('diagnostics_run_network', {
      request: { routeId: 'r1' },
    });
  });

  it('sets formatted error and resets flags on failure or canceled export', async () => {
    vi.mocked(invoke).mockRejectedValueOnce({
      code: 'VALIDATION_FAILED',
      category: 'validation',
      messageKey: 'errors.validationFailed',
      message: 'Domain required',
      retryable: false,
    });

    await expect(diagnosticsService.runNetworkDiagnostics({})).rejects.toBeDefined();
    expect(diagnosticsService.isRunning).toBe(false);
    expect(diagnosticsService.error).toBeTruthy();

    vi.mocked(invoke).mockResolvedValueOnce(null);
    const canceled = await diagnosticsService.exportBundleFile(sampleReport(), false);
    expect(canceled).toBeNull();
    expect(diagnosticsService.isExporting).toBe(false);
  });

  it('builds redacted bundle preview and exports via native Save As', async () => {
    const report = sampleReport();
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        jsonContent: '{"redaction_applied":true}',
        byteSize: 27,
        redactionsCount: 2,
        includesLogs: true,
        suggestedFilename: 'locops-diagnostics-app.localhost.json',
      })
      .mockResolvedValueOnce({
        savedPath: 'C:\\Temp\\locops-diagnostics-app.localhost.json',
        byteSize: 27,
        redactionsCount: 2,
      });

    const preview = await diagnosticsService.buildRedactedPreview(report, true);
    expect(preview.redactionsCount).toBe(2);
    expect(diagnosticsService.bundlePreview?.byteSize).toBe(27);

    const outcome = await diagnosticsService.exportBundleFile(report, true);
    expect(outcome?.savedPath).toContain('locops-diagnostics-app.localhost.json');
  });

  it('navigates cleanly to settings -> diagnostics deep-link without disturbing Alt tabs', () => {
    const nav = new NavigationState();
    nav.navigateToDiagnostics({ domain: 'api.localhost', routeId: 'route-123' });

    expect(nav.currentView).toBe('settings');
    expect(nav.settingsTab).toBe('diagnostics');

    const target = nav.consumePendingDiagnosticTarget();
    expect(target).toEqual({ domain: 'api.localhost', routeId: 'route-123' });
    expect(nav.consumePendingDiagnosticTarget()).toBeNull();
  });

  it('maintains full en-US localization coverage for all RootCauseCodes, stages, statuses, and hints', () => {
    const rootCauses: RootCauseCode[] = [
      'all_healthy',
      'route_inactive',
      'gateway_not_running',
      'dns_missing_hosts_entry',
      'dns_unresolved',
      'dns_external_mismatch',
      'firewall_blocking_gateway',
      'gateway_listener_down',
      'tls_untrusted_local_ca',
      'tls_cert_expired',
      'tls_hostname_mismatch',
      'tls_handshake_failed',
      'backend_unreachable',
      'http_upstream_error',
    ];
    for (const code of rootCauses) {
      expect(enUS[`diagnostics.rootCause.${code}.title`]).toBeTruthy();
      expect(enUS[`diagnostics.rootCause.${code}.desc`]).toBeTruthy();
    }

    for (const stage of ['dns', 'gateway', 'firewall', 'tcp_gateway', 'tls', 'http', 'backend']) {
      expect(enUS[`diagnostics.stage.${stage}`]).toBeTruthy();
    }
    for (const st of ['healthy', 'warning', 'error', 'skipped']) {
      expect(enUS[`diagnostics.status.${st}`]).toBeTruthy();
    }
    for (const hint of [
      'enable_route',
      'start_gateway',
      'add_hosts_entry',
      'verify_hosts_or_dns',
      'check_dns_or_hosts',
      'review_dns_findings',
      'open_firewall_ports',
      'review_firewall_rules',
      'check_port_conflicts',
      'inspect_gateway_service',
      'inspect_gateway_tls',
      'trust_caddy_local_ca',
      'trust_certificate_root',
      'renew_or_replace_cert',
      'check_route_tls_cert',
      'start_upstream_service',
      'check_backend_and_gateway_logs',
      'verify_route_and_app_paths',
    ]) {
      expect(enUS[`diagnostics.hint.${hint}`]).toBeTruthy();
    }
  });

  it('populates openStageMap synchronously and renders NetworkDiagnosticsPanel safely on tab re-entry', async () => {
    const report = sampleReport();
    report.stages[1]!.status = 'warning';
    vi.mocked(invoke).mockResolvedValueOnce(report);

    await diagnosticsService.runNetworkDiagnostics({ routeId: 'r1' });
    expect(diagnosticsService.openStageMap).toEqual({ dns: false, tls: true });

    // Regression test for tab re-entry bug: re-rendering panel with populated activeReport must never throw
    const { body } = render(NetworkDiagnosticsPanel);
    expect(body).toContain('app.localhost');
    expect(body).toContain(t('diagnostics.stage.dns'));
  });

  it('localizes diagnostic stage summaries, detail keys, and detail values', () => {
    const report = sampleReport();
    expect(formatDiagnosticStageSummary(report.stages[0]!, report)).toContain('2');
    expect(formatDiagnosticDetailKey('a_records')).toBe(t('diagnostics.detail.a_records'));
    expect(formatDiagnosticDetailValue('is_loopback', 'true')).toBe(t('common.yes'));
    expect(formatDiagnosticDetailValue('port_443', 'not_configured')).toBe(
      t('diagnostics.value.port_not_configured')
    );
    expect(formatDiagnosticDetailValue('query_status', 'Resolved')).toBe(
      t('diagnostics.value.dns_resolved')
    );
    expect(formatDiagnosticDetailValue('query_status', 'NxDomain')).toBe(
      t('diagnostics.value.dns_not_found')
    );
    expect(formatDiagnosticDetailValue('query_status', 'NoRecords')).toBe(
      t('diagnostics.value.dns_not_found')
    );
    expect(formatDiagnosticDetailValue('query_status', 'ServerFailure')).toBe(
      t('diagnostics.value.dns_error')
    );
    expect(formatDiagnosticDetailValue('query_status', 'NetworkError')).toBe(
      t('diagnostics.value.dns_error')
    );
    expect(formatDiagnosticDetailValue('domain_kind', 'localhost')).toBe(t('dns.kindLocalhost'));

    const healthyBackendStage = {
      stage: 'backend' as const,
      status: 'healthy' as const,
      latency_ms: 4,
      summary_code: 'backend.ok',
      summary: 'ok',
      details: {
        target: '127.0.0.1:4000',
        reachable: 'true',
        message: 'TCP connection succeeded in 4ms',
      },
      remediation_codes: [],
    };
    expect(
      formatDiagnosticDetailValue('message', 'TCP connection succeeded in 4ms', healthyBackendStage)
    ).toBe(t('routes.probeSuccessDesc', { latency: '4' }));

    const unreachableBackendStage = {
      stage: 'backend' as const,
      status: 'error' as const,
      latency_ms: null,
      summary_code: 'backend.unreachable',
      summary: 'err',
      details: { target: '127.0.0.1:4000', reachable: 'false', message: 'connection refused' },
      remediation_codes: [],
    };
    expect(
      formatDiagnosticDetailValue('message', 'connection refused', unreachableBackendStage)
    ).toBe(t('errors.COMMON_CONNECTION_REFUSED'));

    expect(formatDiagnosticDetailValue('resolved_via', 'doh')).toBe('DoH (HTTPS)');
    expect(
      formatDiagnosticStageSummary(
        {
          stage: 'http',
          status: 'skipped',
          latency_ms: null,
          summary_code: 'http.skippedTlsFailed',
          summary: 'skipped',
          details: {},
          remediation_codes: ['inspect_gateway_tls'],
        },
        report
      )
    ).toBe(t('diagnostics.summary.http.skippedTlsFailed'));
    expect(
      formatDiagnosticStageSummary(
        {
          stage: 'dns',
          status: 'healthy',
          latency_ms: 9,
          summary_code: 'dns.okPublic',
          summary: 'ok',
          details: {},
          remediation_codes: [],
        },
        report
      )
    ).toBe(t('diagnostics.summary.dns.okPublic', { ms: 9 }));
  });
});
