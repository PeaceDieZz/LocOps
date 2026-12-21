import { describe, it, expect } from 'vitest';
import { render } from 'svelte/server';
import ConfigDiffModal from '../src/shared/gateway/ConfigDiffModal.svelte';
import ConfigDiffViewer from '../src/shared/gateway/ConfigDiffViewer.svelte';
import ConfigRollbackModal from '../src/shared/gateway/ConfigRollbackModal.svelte';
import {
  formatPreservedDirectives,
  formatRollbackOutcomeMessage,
  formatSnapshotNote,
  parsePreservedDirective,
} from '../src/shared/gateway/snapshotDisplay';
import { enUS } from '../src/shared/i18n/locales/en-US';
import { ruRU } from '../src/shared/i18n/locales/ru-RU';
import type {
  GatewayProviderInfo,
  GatewayCapabilities,
  GatewayStatus,
  AdminApiStatus,
  ValidationOutcome,
  ApplyOutcome,
  RollbackOutcome,
  GatewayConfigSnapshot,
  GatewayDiagnostics,
  CaddyDiscoveryResult,
  CaddyLifecycleOutcome,
  CaddyLifecycleAssessment,
  CaddyConfigSourceFormat,
  CaddyConfigInspection,
  CaddyConfigImportPreview,
  ConfigDiffReport,
  GatewayConfigSnapshotEntry,
  GatewayConfigSnapshotSummary,
} from '../src/types/gateway';

describe('Gateway Contracts & Serialization', () => {
  it('correctly models GatewayProviderInfo', () => {
    const info: GatewayProviderInfo = {
      name: 'Caddy',
      kind: 'caddy',
      version: 'v2.8.4',
      binary_path: 'C:\\Program Files\\Caddy\\caddy.exe',
    };

    expect(info.name).toBe('Caddy');
    expect(info.kind).toBe('caddy');
    expect(info.version).toBe('v2.8.4');

    const json = JSON.stringify(info);
    const parsed = JSON.parse(json) as GatewayProviderInfo;
    expect(parsed).toEqual(info);
  });

  it('correctly models GatewayCapabilities', () => {
    const caps: GatewayCapabilities = {
      zero_downtime_reload: true,
      dry_run_validation: true,
      dynamic_api: true,
      tls_automatic: true,
      tls_custom_cert: true,
      tls_internal_ca: true,
      websocket: true,
      http3: true,
      active_config_inspection: true,
      native_config_export: true,
      metrics: true,
      supported_management_modes: ['locops_managed', 'externally_managed', 'hybrid'],
    };

    expect(caps.zero_downtime_reload).toBe(true);
    expect(caps.supported_management_modes).toContain('locops_managed');
    expect(caps.supported_management_modes).toContain('externally_managed');

    const json = JSON.stringify(caps);
    const parsed = JSON.parse(json) as GatewayCapabilities;
    expect(parsed).toEqual(caps);
  });

  it('correctly models AdminApiStatus variants', () => {
    const reachable: AdminApiStatus = {
      status: 'reachable',
      endpoint: 'http://127.0.0.1:2019',
    };
    const unreachable: AdminApiStatus = {
      status: 'unreachable',
      endpoint: 'http://127.0.0.1:2019',
      reason: 'Connection refused',
    };
    const disabled: AdminApiStatus = { status: 'disabled' };
    const unknown: AdminApiStatus = { status: 'unknown' };

    expect(reachable.status).toBe('reachable');
    expect(unreachable.status).toBe('unreachable');
    expect(disabled.status).toBe('disabled');
    expect(unknown.status).toBe('unknown');
  });

  it('correctly models GatewayStatus and active snapshots', () => {
    const status: GatewayStatus = {
      is_installed: true,
      service_status: 'running',
      admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
      listening_ports: [80, 443, 2019],
      active_routes_count: 3,
      active_snapshot_id: 'snap-4567-89ab',
      mode: 'locops_managed',
      last_reload_epoch_s: 1700000000,
    };

    expect(status.is_installed).toBe(true);
    expect(status.listening_ports).toEqual([80, 443, 2019]);
    expect(status.active_routes_count).toBe(3);
    expect(status.mode).toBe('locops_managed');
  });

  it('correctly models ValidationOutcome and structured diagnostics', () => {
    const success: ValidationOutcome = {
      is_valid: true,
      diagnostics: [],
    };
    expect(success.is_valid).toBe(true);

    const failure: ValidationOutcome = {
      is_valid: false,
      diagnostics: ['Duplicate host entry: test.local'],
      structured_diagnostics: [
        {
          severity: 'error',
          message: 'Duplicate host entry: test.local',
          line: 12,
          directive: 'test.local',
        },
      ],
    };
    expect(failure.is_valid).toBe(false);
    expect(failure.structured_diagnostics?.[0]?.directive).toBe('test.local');
  });

  it('correctly models GatewayConfigSnapshot', () => {
    const snapshot: GatewayConfigSnapshot = {
      id: 'snap-123',
      timestamp_epoch_s: 1700000000,
      routes: [],
      config_hash: 'hash-abc',
      mode: 'locops_managed',
    };

    expect(snapshot.id).toBe('snap-123');
    expect(snapshot.config_hash).toBe('hash-abc');
    expect(snapshot.mode).toBe('locops_managed');
  });

  it('correctly models ApplyOutcome and RollbackOutcome', () => {
    const apply: ApplyOutcome = {
      applied: true,
      active_routes_count: 5,
      message: 'successfully applied 5 routes',
      snapshot_id: 'snap-uuid-1',
      verification_elapsed_ms: 12,
    };
    expect(apply.applied).toBe(true);
    expect(apply.snapshot_id).toBe('snap-uuid-1');

    const rollback: RollbackOutcome = {
      restored: true,
      restored_snapshot_id: 'snap-uuid-prev',
      restored_routes_count: 4,
      message: 'successfully rolled back',
    };
    expect(rollback.restored).toBe(true);
    expect(rollback.restored_snapshot_id).toBe('snap-uuid-prev');
  });

  it('correctly models GatewayDiagnostics', () => {
    const diag: GatewayDiagnostics = {
      provider_info: {
        name: 'Caddy',
        kind: 'caddy',
        version: 'v2.8.4',
        binary_path: null,
      },
      status: {
        is_installed: true,
        service_status: 'running',
        admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
        listening_ports: [80, 443],
        active_routes_count: 2,
        active_snapshot_id: 'snap-1',
        mode: 'locops_managed',
        last_reload_epoch_s: null,
      },
      capabilities: {
        zero_downtime_reload: true,
        dry_run_validation: true,
        dynamic_api: true,
        tls_automatic: true,
        tls_custom_cert: false,
        tls_internal_ca: true,
        websocket: true,
        http3: true,
        active_config_inspection: true,
        native_config_export: true,
        metrics: false,
        supported_management_modes: ['locops_managed'],
      },
      diagnostics_summary: 'All subsystems green',
      collected_at_epoch_s: 1700000000,
    };

    expect(diag.provider_info.name).toBe('Caddy');
    expect(diag.diagnostics_summary).toBe('All subsystems green');
  });

  it('correctly models CaddyDiscoveryResult', () => {
    const discovery: CaddyDiscoveryResult = {
      provider_info: {
        name: 'Caddy',
        kind: 'caddy',
        version: 'v2.8.4',
        binary_path: 'C:\\Program Files\\Caddy\\caddy.exe',
      },
      is_installed: true,
      binary_path: 'C:\\Program Files\\Caddy\\caddy.exe',
      version: 'v2.8.4',
      found_in_path: true,
      candidate_paths: ['C:\\Program Files\\Caddy\\caddy.exe'],
      service_status: 'running',
      service_name: 'caddy',
      process_running: true,
      admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
      listening_ports: [80, 443, 2019],
      status: {
        is_installed: true,
        service_status: 'running',
        admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
        listening_ports: [80, 443, 2019],
        active_routes_count: 0,
        active_snapshot_id: null,
        mode: 'locops_managed',
        last_reload_epoch_s: null,
      },
      diagnostics: ['Detected Caddy version v2.8.4'],
      is_bundled_binary: false,
      bundled_binary_path: null,
    };

    expect(discovery.is_installed).toBe(true);
    expect(discovery.found_in_path).toBe(true);
    expect(discovery.version).toBe('v2.8.4');
    expect(discovery.service_name).toBe('caddy');
    expect(discovery.listening_ports).toContain(2019);
    expect(discovery.is_bundled_binary).toBe(false);
    expect(discovery.bundled_binary_path).toBeNull();

    const json = JSON.stringify(discovery);
    const parsed = JSON.parse(json) as CaddyDiscoveryResult;
    expect(parsed).toEqual(discovery);
  });

  it('correctly models CaddyLifecycleOutcome and CaddyLifecycleAssessment', () => {
    const outcome: CaddyLifecycleOutcome = {
      action: 'start',
      success: true,
      service_name: 'caddy',
      before_status: 'stopped',
      after_status: 'running',
      message: 'Successfully executed Start on service caddy',
      discovery: {
        provider_info: {
          name: 'Caddy',
          kind: 'caddy',
          version: 'v2.8.4',
          binary_path: null,
        },
        is_installed: true,
        binary_path: null,
        version: 'v2.8.4',
        found_in_path: true,
        candidate_paths: [],
        service_status: 'running',
        service_name: 'caddy',
        process_running: true,
        admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
        listening_ports: [80, 443, 2019],
        status: {
          is_installed: true,
          service_status: 'running',
          admin_api_status: { status: 'reachable', endpoint: 'http://127.0.0.1:2019' },
          listening_ports: [80, 443, 2019],
          active_routes_count: 0,
          active_snapshot_id: null,
          mode: 'locops_managed',
          last_reload_epoch_s: null,
        },
        diagnostics: [],
        is_bundled_binary: true,
        bundled_binary_path: 'C:\\Program Files\\LocOps\\caddy\\caddy.exe',
      },
    };

    expect(outcome.action).toBe('start');
    expect(outcome.success).toBe(true);
    expect(outcome.after_status).toBe('running');
    expect(outcome.discovery.is_bundled_binary).toBe(true);
    expect(outcome.discovery.bundled_binary_path).toBe(
      'C:\\Program Files\\LocOps\\caddy\\caddy.exe'
    );

    const installAction: CaddyLifecycleOutcome['action'] = 'install';
    const uninstallAction: CaddyLifecycleOutcome['action'] = 'uninstall';
    expect([installAction, uninstallAction]).toEqual(['install', 'uninstall']);

    const assess: CaddyLifecycleAssessment = {
      discovery: outcome.discovery,
      is_service_registered: true,
      service_name: 'caddy',
      recommended_action: 'none',
      requires_elevation: false,
    };

    expect(assess.is_service_registered).toBe(true);
    expect(assess.recommended_action).toBe('none');
  });

  it('correctly models CaddyConfigInspection', () => {
    const format: CaddyConfigSourceFormat = 'caddyfile';
    const inspection: CaddyConfigInspection = {
      mode: 'hybrid',
      raw_content: 'locops.local {\n    reverse_proxy 127.0.0.1:3000\n    encode gzip\n}\n',
      format,
      discovered_routes: [
        {
          id: 'route-1',
          project_id: 'proj-1',
          domain: 'locops.local',
          target: { host: '127.0.0.1', port: 3000 },
          tls_mode: 'InternalCa',
          status: 'Active',
          created_at_epoch_s: 1700000000,
        },
      ],
      unmanaged_directives: ['encode gzip'],
      is_valid: true,
      diagnostics: [],
    };

    expect(inspection.mode).toBe('hybrid');
    expect(inspection.format).toBe('caddyfile');
    expect(inspection.discovered_routes.length).toBe(1);
    expect(inspection.unmanaged_directives).toContain('encode gzip');
    expect(inspection.is_valid).toBe(true);

    const json = JSON.stringify(inspection);
    const parsed = JSON.parse(json) as CaddyConfigInspection;
    expect(parsed).toEqual(inspection);
  });

  it('correctly models CaddyConfigImportPreview', () => {
    const preview: CaddyConfigImportPreview = {
      source_format: 'caddyfile',
      total_routes_found: 2,
      imported_routes: [
        {
          id: 'route-1',
          project_id: 'proj-1',
          domain: 'api.locops.local',
          target: { host: '127.0.0.1', port: 8080 },
          tls_mode: 'InternalCa',
          status: 'Active',
          created_at_epoch_s: 1700000000,
        },
      ],
      preserved_directives: ['header { Strict-Transport-Security "max-age=31536000;" }'],
      unsupported_directives: [],
      validation: {
        is_valid: true,
        diagnostics: [],
      },
      candidate_hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    };

    expect(preview.source_format).toBe('caddyfile');
    expect(preview.total_routes_found).toBe(2);
    expect(preview.imported_routes.length).toBe(1);
    expect(preview.preserved_directives.length).toBe(1);
    expect(preview.validation.is_valid).toBe(true);
    expect(preview.candidate_hash).toHaveLength(64);

    const json = JSON.stringify(preview);
    const parsed = JSON.parse(json) as CaddyConfigImportPreview;
    expect(parsed).toEqual(preview);
  });

  it('models ConfigDiffReport and renders ConfigDiffViewer and ConfigDiffModal safely in SSR', () => {
    const sampleDiff: ConfigDiffReport = {
      base_label: 'base',
      target_label: 'live',
      base_hash: 'hash-1',
      target_hash: 'hash-2',
      base_timestamp_epoch_s: 1_700_000_000,
      target_timestamp_epoch_s: null,
      has_changes: true,
      routes_added: 1,
      routes_removed: 0,
      routes_modified: 1,
      projects_changed: 1,
      domains_changed: 0,
      caddyfile_lines_added: 2,
      caddyfile_lines_removed: 1,
      route_diffs: [
        {
          domain: 'api.localhost',
          change_kind: 'modified',
          before_target: '127.0.0.1:4000',
          after_target: '127.0.0.1:4001',
          before_status: 'Active',
          after_status: 'Active',
          field_changes: [
            { field: 'target', before: '127.0.0.1:4000', after: '127.0.0.1:4001' },
            { field: 'custom_headers', before: 'Authorization: [REDACTED]', after: 'none' },
          ],
        },
        {
          domain: 'new.localhost',
          change_kind: 'added',
          before_target: null,
          after_target: '127.0.0.1:8080',
          before_status: null,
          after_status: 'Active',
          field_changes: [],
        },
      ],
      project_diffs: [
        {
          id: 'proj-1',
          name: 'Core API',
          change_kind: 'modified',
          field_changes: [{ field: 'name', before: 'API', after: 'Core API' }],
        },
      ],
      domain_diffs: [],
      caddyfile_hunks: [
        {
          old_start: 1,
          old_count: 2,
          new_start: 1,
          new_count: 3,
          lines: [
            { kind: 'context', old_line: 1, new_line: 1, content: 'api.localhost {' },
            {
              kind: 'removed',
              old_line: 2,
              new_line: null,
              content: '  reverse_proxy 127.0.0.1:4000',
            },
            {
              kind: 'added',
              old_line: null,
              new_line: 2,
              content: '  reverse_proxy 127.0.0.1:4001',
            },
            { kind: 'added', old_line: null, new_line: 3, content: '}' },
          ],
        },
      ],
      unified_caddyfile_diff:
        '--- v1\n+++ live\n@@ -1,2 +1,3 @@\n api.localhost {\n-  reverse_proxy 127.0.0.1:4000\n+  reverse_proxy 127.0.0.1:4001\n+}\n',
      includes_projects_and_domains: true,
      redacted_headers_count: 1,
    };

    const viewerHtml = render(ConfigDiffViewer, { props: { diff: sampleDiff } }).body;
    expect(viewerHtml).toContain('api.localhost');
    expect(viewerHtml).toContain('127.0.0.1:4001');
    expect(viewerHtml).toContain('[REDACTED]');

    const summaries: GatewayConfigSnapshotSummary[] = [
      {
        id: 'snap-1',
        timestamp_epoch_s: 1_700_000_000,
        config_hash: 'hash-1',
        routes_count: 1,
        active_routes_count: 1,
        trigger_kind: 'manual',
        label: 'Before API switch',
        note: null,
        is_active: false,
        has_full_state: true,
      },
    ];
    const modalRender = render(ConfigDiffModal, {
      props: { open: true, snapshots: summaries },
    });
    expect(modalRender.body).toBeDefined();

    const targetSnapshot: GatewayConfigSnapshotEntry = {
      id: 'snap-1',
      timestamp_epoch_s: 1_700_000_000,
      config_hash: 'hash-1',
      routes: [],
      caddyfile_preview: 'api.localhost {\n  reverse_proxy 127.0.0.1:4000\n}\n',
      trigger_kind: 'manual',
      label: 'Before API switch',
      note: null,
      is_active: false,
      state_snapshot: {
        schema_version: 1,
        projects: [],
        routes: [],
        domains: [],
        caddyfile: 'api.localhost {\n  reverse_proxy 127.0.0.1:4000\n}\n',
        includes_projects_and_domains: true,
        route_firewall_rules: [
          {
            rule_id: 'route-r1-8085',
            route_id: 'r1',
            display_name: 'Route api.localhost:8085',
            direction: 'Inbound',
            action: 'Allow',
            protocol: 'TCP',
            port: 8085,
            profile: 'Private',
            remote_ips: [],
          },
        ],
      },
    };
    const rollbackRender = render(ConfigRollbackModal, {
      props: { open: true, targetSnapshot },
    });
    expect(rollbackRender.body).toBeDefined();
    expect(targetSnapshot.state_snapshot?.route_firewall_rules?.[0]?.port).toBe(8085);
  });

  it('localizes backend snapshot history notes and preserves custom user notes', () => {
    const tr =
      (dict: Record<string, string>) => (key: string, params?: Record<string, string | number>) => {
        let msg = dict[key] ?? key;
        if (params) {
          for (const [k, v] of Object.entries(params)) {
            msg = msg.replaceAll(`{${k}}`, String(v));
          }
        }
        return msg;
      };

    const ru = tr(ruRU);
    const en = tr(enUS);

    expect(formatSnapshotNote('Initial configuration baseline', ru)).toBe(
      ruRU['gateway.history.note.initial']
    );
    expect(formatSnapshotNote('Created route api.localhost', ru)).toBe(
      'Создан маршрут api.localhost'
    );
    expect(formatSnapshotNote('Updated route web.localhost', en)).toBe(
      'Updated route web.localhost'
    );
    expect(formatSnapshotNote('Deleted route old.localhost', ru)).toBe(
      'Удалён маршрут old.localhost'
    );
    expect(formatSnapshotNote('Deleted project My App (3 routes)', ru)).toBe(
      'Удалён проект «My App» (маршрутов: 3)'
    );
    expect(formatSnapshotNote("Applied saved configuration 'Dev Stack'", ru)).toBe(
      'Применена сохранённая конфигурация «Dev Stack»'
    );
    expect(formatSnapshotNote('Checkpoint before restoring #a1b2c3d4', ru)).toBe(
      'Контрольная точка перед восстановлением #a1b2c3d4'
    );
    expect(formatSnapshotNote('Saved automatically before rollback to #deadbeef', ru)).toBe(
      'Сохранено перед восстановлением #deadbeef'
    );
    expect(formatSnapshotNote('Restored from LocOps backup bundle', ru)).toBe(
      ruRU['gateway.history.note.restoredBackup']
    );

    expect(formatSnapshotNote('Перед обновлением TLS сертификата', ru)).toBe(
      'Перед обновлением TLS сертификата'
    );
    expect(formatSnapshotNote(null, ru)).toBe('');

    expect(
      formatRollbackOutcomeMessage(
        { restored_routes_count: 4, active_routes_count: 3, caddy_applied: true },
        ru
      )
    ).toBe('Восстановлен снимок конфигурации (маршрутов: 4, активных в Caddy: 3)');
    expect(
      formatRollbackOutcomeMessage(
        { restored_routes_count: 4, active_routes_count: 3, caddy_applied: false },
        en
      )
    ).toBe(
      'Restored configuration snapshot in database (4 routes); Caddy will load it when started'
    );
  });

  it('parses @global/@site preserved directives cleanly and filters stray brace artifacts', () => {
    expect(parsePreservedDirective('@global: debug')).toEqual({
      scope: 'global',
      directive: 'debug',
    });
    expect(parsePreservedDirective('@site(app.local): encode gzip')).toEqual({
      scope: 'app.local',
      directive: 'encode gzip',
    });
    expect(parsePreservedDirective('@site(app.local): }')).toBeNull();
    expect(parsePreservedDirective('@global: {')).toBeNull();
    expect(parsePreservedDirective('}')).toBeNull();
    expect(parsePreservedDirective('handler(headers): {"set":{}}')).toEqual({
      scope: null,
      directive: 'handler(headers): {"set":{}}',
    });

    expect(
      formatPreservedDirectives([
        '@global: debug',
        '@site(app.local): }',
        '@site(app.local): encode gzip',
        '}',
      ])
    ).toEqual([
      { scope: 'global', directive: 'debug' },
      { scope: 'app.local', directive: 'encode gzip' },
    ]);
  });
});
