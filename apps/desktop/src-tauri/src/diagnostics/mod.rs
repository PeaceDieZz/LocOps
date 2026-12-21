//! End-to-end Network Diagnostics and Redacted Bundle Export IPC handlers (LOC-0060).

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use locops_core::application::diagnostics_service::{
    build_redacted_route_summary, synthesize_network_diagnostic_report,
    NetworkDiagnosticObservations,
};
use locops_core::application::dns_service::DnsDiagnosticService;
use locops_core::application::firewall_service::FirewallService;
use locops_core::domain::app_error::AppError;
use locops_core::domain::diagnostics::{
    DiagnosticBundle, FirewallStageSnapshot, GatewayStageSnapshot, NetworkDiagnosticReport,
};
use locops_core::domain::dns::DomainKind;
use locops_core::domain::models::{DomainName, Route, RouteId, RouteStatus, TlsMode};
use locops_core::domain::platform::ServiceStatus;
use locops_core::domain::AdminApiStatus;
use locops_core::ports::{
    CaTrustPort, DnsResolverPort, FirewallDiscoveryPort, FirewallManagerPort, HostsFilePort,
    NetworkProbePort, RouteRepositoryPort,
};
use locops_gateway::CaddyGatewayProvider;
use locops_platform::probe_upstream_target;
use locops_storage::SqliteStorage;

use crate::firewall::{
    handle_get_gateway_ports_status_with_caddy, handle_list_firewall_rules, FirewallActionDto,
};
use crate::logging::{read_recent_logs, redact_sensitive_text};
use crate::paths::AppPaths;

const RECENT_LOG_LIMIT: usize = 100;
const PROBE_TIMEOUT_MS: u64 = 1500;
static DIAG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// IPC request payload for running 7-stage network diagnostics.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnosticRequest {
    pub route_id: Option<String>,
    pub domain: Option<String>,
    pub backend_host: Option<String>,
    pub backend_port: Option<u16>,
    pub tls_mode: Option<String>,
}

/// Preview payload returned prior to saving a redacted diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticBundlePreview {
    pub json_content: String,
    pub byte_size: usize,
    pub redactions_count: usize,
    pub includes_logs: bool,
    pub suggested_filename: String,
}

/// Result returned when the user saves a redacted diagnostic bundle via Save As dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticExportOutcome {
    pub saved_path: String,
    pub byte_size: usize,
    pub redactions_count: usize,
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_optional_tls_mode(raw: Option<&str>) -> Option<TlsMode> {
    raw.map(|v| match v.trim().to_ascii_lowercase().as_str() {
        "disabled" | "off" | "http" => TlsMode::Disabled,
        "custom" | "custom_cert" | "customcert" => TlsMode::CustomCert,
        "internal" | "internalca" | "internal_ca" => TlsMode::InternalCa,
        _ => TlsMode::Auto,
    })
}

fn sanitize_filename_segment(domain: &str) -> String {
    let cleaned: String = domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', '-', '_']);
    if trimmed.is_empty() {
        "domain".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn default_tls_mode_for_domain(domain: &DomainName) -> TlsMode {
    match DomainKind::classify(domain) {
        DomainKind::Localhost | DomainKind::LocalTld => TlsMode::InternalCa,
        DomainKind::PublicFqdn => TlsMode::Auto,
    }
}

/// Borrowed runtime dependencies injected into [`handle_run_network_diagnostics`].
pub struct DiagnosticRuntimeDeps<'a, R, H, C, N, FM: FirewallManagerPort, FD: FirewallDiscoveryPort>
{
    pub storage: &'a SqliteStorage,
    pub provider: &'a CaddyGatewayProvider,
    pub resolver: &'a Arc<R>,
    pub hosts_file: &'a Arc<H>,
    pub ca_trust: &'a C,
    pub net_probe: &'a N,
    pub firewall_service: &'a FirewallService<FM, FD>,
}

/// Pure handler executing end-to-end 7-stage network diagnostics.
pub fn handle_run_network_diagnostics<R, H, C, N, FM, FD>(
    deps: DiagnosticRuntimeDeps<'_, R, H, C, N, FM, FD>,
    request: NetworkDiagnosticRequest,
) -> Result<NetworkDiagnosticReport, AppError>
where
    R: DnsResolverPort + Send + Sync + 'static,
    H: HostsFilePort + Send + Sync + 'static,
    C: CaTrustPort + Send + Sync,
    N: NetworkProbePort + Send + Sync,
    FM: FirewallManagerPort + Send + Sync,
    FD: FirewallDiscoveryPort + Send + Sync,
{
    let DiagnosticRuntimeDeps {
        storage,
        provider,
        resolver,
        hosts_file,
        ca_trust,
        net_probe,
        firewall_service,
    } = deps;
    let started_at = Instant::now();
    let route_repo = storage.route_repository();

    let matched_route: Option<Route> = if let Some(ref rid_str) = request.route_id {
        let trimmed = rid_str.trim();
        if trimmed.is_empty() {
            None
        } else {
            let route_id = RouteId::parse(trimmed)?;
            route_repo.get_route(&route_id)?
        }
    } else {
        None
    };

    let domain: DomainName = if let Some(ref route) = matched_route {
        route.domain.clone()
    } else if let Some(ref dom_str) = request.domain {
        DomainName::parse(dom_str)?
    } else {
        return Err(AppError::validation(
            "Either a routeId or domain name must be provided for network diagnostics",
        ));
    };

    // If caller passed only domain, see if a route exists for that domain in SQLite
    let route = match matched_route {
        Some(r) => Some(r),
        None => route_repo.find_by_domain(&domain).ok().flatten(),
    };

    let domain_kind = DomainKind::classify(&domain);
    let tls_mode = parse_optional_tls_mode(request.tls_mode.as_deref())
        .or_else(|| route.as_ref().map(|r| r.tls_mode))
        .unwrap_or_else(|| default_tls_mode_for_domain(&domain));

    let backend_target: Option<(String, u16)> = match (
        request
            .backend_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        request.backend_port.filter(|&p| p > 0),
    ) {
        (Some(h), Some(p)) => {
            let safe_backend = locops_platform::network_probe::validate_loopback_connect_host(h)?;
            Some((safe_backend, p))
        }
        _ => route
            .as_ref()
            .map(|r| (r.target.host().to_string(), r.target.port())),
    };

    let route_id_str = route.as_ref().map(|r| r.id.to_string());
    let route_status = route.as_ref().map(|r| r.status);
    let domain_str = domain.as_str().to_string();

    // Execute independent subsystem probes concurrently
    let resolver_port: Arc<dyn DnsResolverPort> = Arc::clone(resolver) as Arc<dyn DnsResolverPort>;
    let hosts_port: Arc<dyn HostsFilePort> = Arc::clone(hosts_file) as Arc<dyn HostsFilePort>;
    let dns_service = DnsDiagnosticService::new(resolver_port, hosts_port);

    let (dns_res, discovery, ca_info, firewall_snapshot, tcp_80, tcp_443, backend_probe) =
        std::thread::scope(|s| {
            let dns_h = s.spawn(|| dns_service.diagnose_domain(&domain, None));
            let gw_h = s.spawn(|| {
                let disc = provider.discover_caddy();
                let ca = provider.get_pki_ca_status().ok().and_then(|ca_status| {
                    if ca_status.root_cert_pem.is_none() && ca_status.thumbprint_sha256.is_empty() {
                        return None;
                    }
                    let trusted = ca_status
                        .root_cert_pem
                        .as_deref()
                        .and_then(|pem| {
                            ca_trust
                                .check_ca_trust(pem, &ca_status.thumbprint_sha256)
                                .ok()
                        })
                        .unwrap_or(ca_status.is_system_trusted);
                    Some((ca_status.thumbprint_sha256, trusted))
                });
                (disc, ca)
            });
            let tcp80_h = s.spawn(|| net_probe.probe_tcp("127.0.0.1", 80, PROBE_TIMEOUT_MS));
            let tcp443_h = s.spawn(|| net_probe.probe_tcp("127.0.0.1", 443, PROBE_TIMEOUT_MS));
            let backend_h = backend_target
                .as_ref()
                .map(|(h, p)| s.spawn(move || probe_upstream_target(h, *p, PROBE_TIMEOUT_MS)));

            let dns_out = match dns_h.join() {
                Ok(Ok(d)) => Ok(d),
                Ok(Err(e)) => Err(e.message),
                Err(_) => Err("DNS diagnostic worker panicked".to_string()),
            };

            let (disc, ca) = gw_h.join().unwrap_or_else(|_| {
                (
                    locops_core::domain::CaddyDiscoveryResult::not_installed(
                        Vec::new(),
                        ServiceStatus::Unknown,
                        vec!["Gateway discovery thread panicked".to_string()],
                    ),
                    None,
                )
            });

            let caddy_bin = disc.binary_path.as_deref();
            let fw_snap = inspect_firewall_stage(
                firewall_service,
                storage,
                route_id_str.as_deref(),
                caddy_bin,
            );

            let tcp_80_out = tcp80_h.join().unwrap_or_else(|_| {
                locops_core::domain::diagnostics::TcpProbeOutcome {
                    address: "127.0.0.1:80".to_string(),
                    reachable: false,
                    latency_ms: None,
                    error: Some("TCP :80 probe panicked".to_string()),
                }
            });
            let tcp_443_out = tcp443_h.join().unwrap_or_else(|_| {
                locops_core::domain::diagnostics::TcpProbeOutcome {
                    address: "127.0.0.1:443".to_string(),
                    reachable: false,
                    latency_ms: None,
                    error: Some("TCP :443 probe panicked".to_string()),
                }
            });
            let backend_out = backend_h.and_then(|h| h.join().ok());

            (
                dns_out,
                disc,
                ca,
                fw_snap,
                tcp_80_out,
                tcp_443_out,
                backend_out,
            )
        });

    // Run TLS + HTTP/HTTPS Gateway probe over loopback when the corresponding listener is reachable
    let https_expected = !matches!(tls_mode, TlsMode::Disabled);
    let (tls_details, http_details) = if https_expected {
        if tcp_443.reachable {
            let expected_fp = ca_info.as_ref().map(|(fp, _)| fp.as_str());
            let ca_trusted = ca_info.as_ref().map(|(_, trusted)| *trusted);
            let (tls, http) = net_probe.probe_tls_and_https(
                "127.0.0.1",
                443,
                &domain_str,
                expected_fp,
                ca_trusted,
                PROBE_TIMEOUT_MS,
            );
            (Some(tls), http)
        } else {
            (None, None)
        }
    } else if tcp_80.reachable {
        let http =
            net_probe.probe_http_over_gateway("127.0.0.1", 80, &domain_str, PROBE_TIMEOUT_MS);
        (None, Some(http))
    } else {
        (None, None)
    };

    let gateway_running = discovery.service_status == ServiceStatus::Running
        || discovery.process_running
        || tcp_80.reachable
        || tcp_443.reachable;

    let gateway_snapshot = GatewayStageSnapshot {
        is_installed: discovery.is_installed || discovery.process_running,
        is_running: gateway_running,
        admin_api_reachable: matches!(discovery.admin_api_status, AdminApiStatus::Reachable { .. }),
        version: discovery.version,
        route_configured: route.is_some(),
        route_active: route_status == Some(RouteStatus::Active),
    };

    let checked_at = current_epoch_s();
    let total_duration_ms = started_at.elapsed().as_millis().max(1) as u64;
    let seq = DIAG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    Ok(synthesize_network_diagnostic_report(
        NetworkDiagnosticObservations {
            id: format!("diag-{checked_at}-{seq}"),
            checked_at_epoch_s: checked_at,
            total_duration_ms,
            domain: domain_str,
            route_id: route_id_str,
            domain_kind,
            tls_mode,
            route_status,
            dns_result: dns_res,
            gateway_snapshot,
            firewall_snapshot,
            tcp_http_80: tcp_80,
            tcp_https_443: tcp_443,
            tls_details,
            http_details,
            backend_probe,
        },
    ))
}

fn inspect_firewall_stage<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    firewall_service: &FirewallService<M, D>,
    storage: &SqliteStorage,
    route_id: Option<&str>,
    caddy_bin: Option<&std::path::Path>,
) -> FirewallStageSnapshot {
    let gw_ports = handle_get_gateway_ports_status_with_caddy(firewall_service, caddy_bin);
    let custom_blocked_ports = match (
        route_id,
        handle_list_firewall_rules(firewall_service, storage),
    ) {
        (Some(rid), Ok(rules_resp)) => rules_resp
            .managed_rules
            .into_iter()
            .filter(|r| r.route_id.as_deref() == Some(rid) && r.action == FirewallActionDto::Block)
            .map(|r| r.port)
            .collect(),
        _ => Vec::new(),
    };

    match gw_ports {
        Ok(status) => {
            let state_str = |s: crate::firewall::GatewayPortState| match s {
                crate::firewall::GatewayPortState::Open => "open",
                crate::firewall::GatewayPortState::Blocked => "blocked",
                crate::firewall::GatewayPortState::NotConfigured => "not_configured",
            };
            FirewallStageSnapshot {
                port80_state: state_str(status.port80_state).to_string(),
                port443_state: state_str(status.port443_state).to_string(),
                external_blocking_rules: status
                    .external_blocking_rules
                    .into_iter()
                    .map(|c| c.rule_name)
                    .collect(),
                route_custom_ports_blocked: custom_blocked_ports,
                inspected: true,
                details: status.details,
            }
        }
        Err(err) => FirewallStageSnapshot {
            port80_state: "unknown".to_string(),
            port443_state: "unknown".to_string(),
            external_blocking_rules: Vec::new(),
            route_custom_ports_blocked: custom_blocked_ports,
            inspected: false,
            details: format!("Firewall inspection skipped: {}", err.message),
        },
    }
}

fn redact_json_value_in_place(value: &mut serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => {
            let redacted = redact_sensitive_text(s);
            let masks = redacted.matches("[REDACTED]").count()
                + redacted.matches("[REDACTED_PRIVATE_KEY]").count();
            *s = redacted;
            masks
        }
        serde_json::Value::Array(items) => items.iter_mut().map(redact_json_value_in_place).sum(),
        serde_json::Value::Object(map) => {
            let mut total = 0;
            for (k, v) in map.iter_mut() {
                let lower_key = k.to_ascii_lowercase();
                if matches!(
                    lower_key.as_str(),
                    "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "set-cookie"
                        | "x-api-key"
                        | "x-auth-token"
                        | "private_key"
                        | "private_key_pem"
                        | "client_secret"
                        | "password"
                ) {
                    *v = serde_json::Value::String("[REDACTED]".to_string());
                    total += 1;
                } else {
                    total += redact_json_value_in_place(v);
                }
            }
            total
        }
        _ => 0,
    }
}

/// Pure handler building a multi-layer redacted diagnostic JSON bundle ready for preview or export.
pub fn handle_build_redacted_bundle(
    storage: &SqliteStorage,
    paths: &AppPaths,
    report: NetworkDiagnosticReport,
    include_logs: bool,
) -> Result<DiagnosticBundlePreview, AppError> {
    let route_summary = match report.route_id.as_deref() {
        Some(rid) => RouteId::parse(rid)
            .ok()
            .and_then(|id| storage.route_repository().get_route(&id).ok().flatten())
            .as_ref()
            .map(build_redacted_route_summary),
        None => None,
    };

    let recent_logs = if include_logs {
        read_recent_logs(&paths.log_dir, Some(RECENT_LOG_LIMIT))
            .unwrap_or_default()
            .into_iter()
            .map(|line| redact_sensitive_text(&line))
            .collect()
    } else {
        Vec::new()
    };

    let exported_at = current_epoch_s();
    let domain_slug = sanitize_filename_segment(&report.domain);
    let suggested_filename = format!("locops-diagnostics-{domain_slug}-{exported_at}.json");

    let bundle = DiagnosticBundle {
        schema_version: 1,
        exported_at_epoch_s: exported_at,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        os_arch: std::env::consts::ARCH.to_string(),
        report,
        route_summary,
        recent_logs,
        redaction_applied: true,
    };

    // Recursively redact every JSON string leaf before formatting so regex replacement
    // never corrupts JSON quotes or commas and catches nested/escaped fields safely.
    let mut bundle_value = serde_json::to_value(&bundle)
        .map_err(|e| AppError::internal(format!("Failed preparing diagnostic bundle JSON: {e}")))?;
    let redactions_count = redact_json_value_in_place(&mut bundle_value);

    let redacted_json = serde_json::to_string_pretty(&bundle_value)
        .map_err(|e| AppError::internal(format!("Failed serializing diagnostic bundle: {e}")))?;
    let byte_size = redacted_json.len();

    Ok(DiagnosticBundlePreview {
        json_content: redacted_json,
        byte_size,
        redactions_count,
        includes_logs: include_logs,
        suggested_filename,
    })
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[cfg(not(test))]
use crate::storage_state::ManagedStorage;

#[cfg(not(test))]
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn diagnostics_run_network(
    request: NetworkDiagnosticRequest,
    storage: tauri::State<'_, ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    resolver: tauri::State<'_, locops_platform::NativeDnsResolver>,
    hosts_file: tauri::State<'_, locops_platform::NativeHostsFileReader>,
    ca_trust: tauri::State<'_, locops_platform::NativeCaTrustAdapter>,
    net_probe: tauri::State<'_, locops_platform::NativeNetworkProbeAdapter>,
    firewall_service: tauri::State<'_, Arc<crate::firewall::NativeFirewallService>>,
) -> Result<NetworkDiagnosticReport, AppError> {
    let storage_clone = storage.require_ready()?;
    let provider_clone = Arc::clone(&provider);
    let resolver_arc = Arc::new(resolver.inner().clone());
    let hosts_arc = Arc::new(hosts_file.inner().clone());
    let ca_trust_clone = ca_trust.inner().clone();
    let probe_clone = net_probe.inner().clone();
    let fw_clone = Arc::clone(&firewall_service);

    tauri::async_runtime::spawn_blocking(move || {
        handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage_clone,
                provider: &provider_clone,
                resolver: &resolver_arc,
                hosts_file: &hosts_arc,
                ca_trust: &ca_trust_clone,
                net_probe: &probe_clone,
                firewall_service: &fw_clone,
            },
            request,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Network diagnostic task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn diagnostics_build_redacted_bundle(
    report: NetworkDiagnosticReport,
    include_logs: bool,
    storage: tauri::State<'_, ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<DiagnosticBundlePreview, AppError> {
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();

    tauri::async_runtime::spawn_blocking(move || {
        handle_build_redacted_bundle(&storage_clone, &paths_clone, report, include_logs)
    })
    .await
    .map_err(|e| AppError::internal(format!("Bundle preview task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn diagnostics_export_bundle_file(
    report: NetworkDiagnosticReport,
    include_logs: bool,
    storage: tauri::State<'_, ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
) -> Result<Option<DiagnosticExportOutcome>, AppError> {
    let storage_clone = storage.require_ready()?;
    let paths_clone = paths.inner().clone();

    let preview = tauri::async_runtime::spawn_blocking(move || {
        handle_build_redacted_bundle(&storage_clone, &paths_clone, report, include_logs)
    })
    .await
    .map_err(|e| AppError::internal(format!("Bundle export preparation failed: {e}")))??;

    let dialog = rfd::AsyncFileDialog::new()
        .set_title("Export Redacted LocOps Diagnostics")
        .set_file_name(&preview.suggested_filename)
        .add_filter("JSON", &["json"]);

    let Some(file) = dialog.save_file().await else {
        return Ok(None);
    };

    let target_path = file.path().to_path_buf();
    let content = preview.json_content;
    let byte_size = preview.byte_size;
    let redactions_count = preview.redactions_count;

    tauri::async_runtime::spawn_blocking(move || {
        std::fs::write(&target_path, content).map(|()| target_path)
    })
    .await
    .map_err(|e| AppError::internal(format!("Failed writing diagnostic bundle: {e}")))?
    .map(|saved| {
        Some(DiagnosticExportOutcome {
            saved_path: saved.to_string_lossy().to_string(),
            byte_size,
            redactions_count,
        })
    })
    .map_err(|e| AppError::io(format!("Failed saving diagnostic bundle file: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::application::diagnostics_service::InMemoryNetworkProbeAdapter;
    use locops_core::application::in_memory::{
        InMemoryCaTrustAdapter, InMemoryFirewallDiscovery, InMemoryFirewallManager,
        MockDnsResolver, MockHostsFileReader,
    };
    use locops_core::domain::diagnostics::RootCauseCode;
    use locops_core::domain::models::{HeaderDirection, HeaderRule, Project, UpstreamTarget};
    use locops_core::ports::ProjectRepositoryPort;
    use tempfile::tempdir;

    #[test]
    fn test_run_network_diagnostics_detects_inactive_route() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let project = Project::new("App", None, 100).unwrap();
        storage.project_repository().save_project(&project).unwrap();

        let route = Route::new(
            project.id,
            DomainName::parse("app.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
            TlsMode::InternalCa,
            100,
        );
        storage.route_repository().save_route(&route).unwrap();

        let provider = CaddyGatewayProvider::simulated();
        let resolver = Arc::new(MockDnsResolver::default());
        let hosts = Arc::new(MockHostsFileReader::new(std::path::PathBuf::from(
            "/etc/hosts",
        )));
        let ca_trust = InMemoryCaTrustAdapter::new();
        let probe = InMemoryNetworkProbeAdapter::new();
        let fw = FirewallService::new(
            Arc::new(InMemoryFirewallManager::default()),
            Arc::new(InMemoryFirewallDiscovery::default()),
        );

        let report = handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage,
                provider: &provider,
                resolver: &resolver,
                hosts_file: &hosts,
                ca_trust: &ca_trust,
                net_probe: &probe,
                firewall_service: &fw,
            },
            NetworkDiagnosticRequest {
                route_id: Some(route.id.to_string()),
                domain: None,
                backend_host: None,
                backend_port: None,
                tls_mode: None,
            },
        )
        .expect("diagnostic run should succeed");

        assert_eq!(report.domain, "app.localhost");
        assert_eq!(report.stages.len(), 7);
        assert_eq!(report.root_cause_code, RootCauseCode::RouteInactive);
    }

    #[test]
    fn test_build_redacted_bundle_strips_all_secrets() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let dir = tempdir().unwrap();
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            config_dir: dir.path().join("config"),
            log_dir: dir.path().join("logs"),
            cache_dir: dir.path().join("cache"),
            resource_dir: dir.path().join("resources"),
        };
        std::fs::create_dir_all(&paths.log_dir).unwrap();

        let log_file = paths.log_dir.join("locops.log");
        std::fs::write(
            &log_file,
            "INFO auth header Authorization: Bearer super-jwt-token\n\
             WARN key -----BEGIN RSA PRIVATE KEY-----\nMIIE_FAKE_KEY_BODY\n-----END RSA PRIVATE KEY-----\n\
             INFO url https://app.localhost/cb?token=secret_qs_val&refresh_token=rt_secret&code=oauth_code_1&ok=1\n\
             INFO creds https://:pat_secret_tok@git.example.com/org\n\
             INFO uri locops-secret://vault/cert-key-99\n",
        )
        .unwrap();

        let project = Project::new("SecretApp", None, 100).unwrap();
        storage.project_repository().save_project(&project).unwrap();
        let route = Route::new(
            project.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::InternalCa,
            100,
        )
        .with_options(
            true,
            vec![
                HeaderRule::new(
                    "Authorization",
                    "Bearer header-secret-123",
                    HeaderDirection::Request,
                ),
                HeaderRule::new("X-Custom-Mode", "dev", HeaderDirection::Request),
            ],
        );
        storage.route_repository().save_route(&route).unwrap();

        let provider = CaddyGatewayProvider::simulated();
        let resolver = Arc::new(MockDnsResolver::default());
        let hosts = Arc::new(MockHostsFileReader::new(std::path::PathBuf::from(
            "/etc/hosts",
        )));
        let ca_trust = InMemoryCaTrustAdapter::new();
        let probe = InMemoryNetworkProbeAdapter::new();
        let fw = FirewallService::new(
            Arc::new(InMemoryFirewallManager::default()),
            Arc::new(InMemoryFirewallDiscovery::default()),
        );

        let mut report = handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage,
                provider: &provider,
                resolver: &resolver,
                hosts_file: &hosts,
                ca_trust: &ca_trust,
                net_probe: &probe,
                firewall_service: &fw,
            },
            NetworkDiagnosticRequest {
                route_id: Some(route.id.to_string()),
                domain: None,
                backend_host: None,
                backend_port: None,
                tls_mode: None,
            },
        )
        .unwrap();

        if let Some(ref mut http) = report.http_details {
            http.redirect_location =
                Some("https://api.localhost/oauth?code=leak_code&token=leak_tok".to_string());
        }

        let preview = handle_build_redacted_bundle(&storage, &paths, report, true).unwrap();
        // Output MUST remain strictly parseable JSON after redaction!
        let parsed: DiagnosticBundle = serde_json::from_str(&preview.json_content)
            .expect("redacted bundle must remain valid JSON");
        assert!(parsed.redaction_applied);
        assert!(!preview.json_content.contains("super-jwt-token"));
        assert!(!preview.json_content.contains("MIIE_FAKE_KEY_BODY"));
        assert!(!preview.json_content.contains("secret_qs_val"));
        assert!(!preview.json_content.contains("rt_secret"));
        assert!(!preview.json_content.contains("oauth_code_1"));
        assert!(!preview.json_content.contains("pat_secret_tok"));
        assert!(!preview.json_content.contains("vault/cert-key-99"));
        assert!(!preview.json_content.contains("header-secret-123"));
        assert!(!preview.json_content.contains("leak_code"));
        assert!(!preview.json_content.contains("leak_tok"));
        assert!(preview.json_content.contains("X-Custom-Mode"));
        assert!(preview.json_content.contains("dev"));
        assert!(preview.redactions_count >= 5);
    }

    #[test]
    fn test_run_network_diagnostics_active_route_validation_and_ssrf_guard() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let dir = tempdir().unwrap();
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            config_dir: dir.path().join("config"),
            log_dir: dir.path().join("logs"),
            cache_dir: dir.path().join("cache"),
            resource_dir: dir.path().join("resources"),
        };

        let project = Project::new("LiveApp", None, 100).unwrap();
        storage.project_repository().save_project(&project).unwrap();
        let mut route = Route::new(
            project.id,
            DomainName::parse("live.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::InternalCa,
            100,
        );
        route.status = RouteStatus::Active;
        storage.route_repository().save_route(&route).unwrap();

        let provider = CaddyGatewayProvider::simulated();
        let resolver = Arc::new(MockDnsResolver::default());
        let hosts = Arc::new(MockHostsFileReader::new(std::path::PathBuf::from(
            "/etc/hosts",
        )));
        let ca_trust = InMemoryCaTrustAdapter::new();
        let probe = InMemoryNetworkProbeAdapter::new();
        probe.tcp_results.lock().unwrap().insert(
            443,
            locops_core::domain::diagnostics::TcpProbeOutcome {
                address: "127.0.0.1:443".to_string(),
                reachable: true,
                latency_ms: Some(1),
                error: None,
            },
        );
        let fw = FirewallService::new(
            Arc::new(InMemoryFirewallManager::default()),
            Arc::new(InMemoryFirewallDiscovery::default()),
        );

        let report = handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage,
                provider: &provider,
                resolver: &resolver,
                hosts_file: &hosts,
                ca_trust: &ca_trust,
                net_probe: &probe,
                firewall_service: &fw,
            },
            NetworkDiagnosticRequest {
                route_id: None,
                domain: Some("live.localhost".to_string()),
                backend_host: None,
                backend_port: None,
                tls_mode: None,
            },
        )
        .unwrap();
        assert_eq!(
            report.route_id.as_deref(),
            Some(route.id.to_string().as_str())
        );
        assert!(report.tls_details.is_some());
        assert!(report.http_details.is_some());

        let no_logs_preview =
            handle_build_redacted_bundle(&storage, &paths, report, false).unwrap();
        assert!(!no_logs_preview.includes_logs);
        let parsed: DiagnosticBundle = serde_json::from_str(&no_logs_preview.json_content).unwrap();
        assert!(parsed.recent_logs.is_empty());

        // Validation: missing target rejected
        assert!(handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage,
                provider: &provider,
                resolver: &resolver,
                hosts_file: &hosts,
                ca_trust: &ca_trust,
                net_probe: &probe,
                firewall_service: &fw,
            },
            NetworkDiagnosticRequest {
                route_id: None,
                domain: None,
                backend_host: None,
                backend_port: None,
                tls_mode: None,
            },
        )
        .is_err());

        // Security: non-loopback backend_host override rejected
        assert!(handle_run_network_diagnostics(
            DiagnosticRuntimeDeps {
                storage: &storage,
                provider: &provider,
                resolver: &resolver,
                hosts_file: &hosts,
                ca_trust: &ca_trust,
                net_probe: &probe,
                firewall_service: &fw,
            },
            NetworkDiagnosticRequest {
                route_id: None,
                domain: Some("live.localhost".to_string()),
                backend_host: Some("169.254.169.254".to_string()),
                backend_port: Some(80),
                tls_mode: None,
            },
        )
        .is_err());
    }
}
