use super::*;
use crate::domain::dns::{DnsIssue, DnsIssueKind, DnsQueryStatus, HostsFileInspection};
use crate::domain::models::{DomainName, HeaderDirection, UpstreamTarget};

fn healthy_observations() -> NetworkDiagnosticObservations {
    let domain = DomainName::parse("app.localhost").unwrap();
    NetworkDiagnosticObservations {
        id: "diag-1".to_string(),
        checked_at_epoch_s: 1_700_000_000,
        total_duration_ms: 42,
        domain: "app.localhost".to_string(),
        route_id: Some("r1".to_string()),
        domain_kind: DomainKind::Localhost,
        tls_mode: TlsMode::InternalCa,
        route_status: Some(RouteStatus::Active),
        dns_result: Ok(DnsDiagnosticResult {
            domain,
            kind: DomainKind::Localhost,
            query_status: DnsQueryStatus::Resolved,
            system_ips: vec!["127.0.0.1".parse().unwrap()],
            a_records: vec!["127.0.0.1".parse().unwrap()],
            aaaa_records: vec![],
            cname_records: vec![],
            public_dns_via_doh: false,
            is_loopback: true,
            matches_expected_ip: true,
            expected_ips: vec!["127.0.0.1".parse().unwrap()],
            hosts_file: HostsFileInspection::default(),
            issues: vec![DnsIssue {
                kind: DnsIssueKind::Rfc6761LoopbackReady,
                severity: IssueSeverity::Info,
                message: "ok".to_string(),
                remediation_hint: String::new(),
            }],
            latency_ms: 2,
            checked_at_epoch_s: 1_700_000_000,
            endpoint_probe: None,
        }),
        gateway_snapshot: GatewayStageSnapshot {
            is_installed: true,
            is_running: true,
            admin_api_reachable: true,
            version: Some("v2.8.4".to_string()),
            route_configured: true,
            route_active: true,
        },
        firewall_snapshot: FirewallStageSnapshot {
            port80_state: "open".to_string(),
            port443_state: "open".to_string(),
            external_blocking_rules: vec![],
            route_custom_ports_blocked: vec![],
            inspected: true,
            details: "open".to_string(),
        },
        tcp_http_80: TcpProbeOutcome {
            address: "127.0.0.1:80".to_string(),
            reachable: true,
            latency_ms: Some(1),
            error: None,
        },
        tcp_https_443: TcpProbeOutcome {
            address: "127.0.0.1:443".to_string(),
            reachable: true,
            latency_ms: Some(1),
            error: None,
        },
        tls_details: Some(TlsProbeDetails {
            sni_domain: "app.localhost".to_string(),
            port: 443,
            handshake_ok: true,
            tls_version: Some("TLSv1.3".to_string()),
            alpn: Some("http/1.1".to_string()),
            cert_subject_cn: Some("app.localhost".to_string()),
            cert_issuer: Some("Caddy Local Authority".to_string()),
            cert_sans: vec!["app.localhost".to_string()],
            cert_fingerprint_sha256: Some("AA:BB".to_string()),
            not_before_epoch_s: Some(0),
            not_after_epoch_s: Some(4_000_000_000),
            days_until_expiry: Some(30),
            is_expired: false,
            hostname_matches: true,
            os_trusted: true,
            is_caddy_local_ca: true,
            chain_length: 2,
            latency_ms: Some(5),
            error: None,
        }),
        http_details: Some(HttpProbeDetails {
            scheme: "https".to_string(),
            host_header: "app.localhost".to_string(),
            port: 443,
            method: "HEAD".to_string(),
            status_code: Some(200),
            status_reason: Some("OK".to_string()),
            latency_ms: Some(7),
            redirect_location: None,
            server_header: Some("Caddy".to_string()),
            via_gateway: true,
            response_headers: vec![("server".to_string(), "Caddy".to_string())],
            error: None,
        }),
        backend_probe: Some(BackendProbeResult {
            target: UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            is_reachable: true,
            latency_ms: Some(2),
            message: "ok".to_string(),
        }),
    }
}

#[test]
fn test_synthesize_all_healthy_report() {
    let report = synthesize_network_diagnostic_report(healthy_observations());
    assert_eq!(report.root_cause_code, RootCauseCode::AllHealthy);
    assert_eq!(report.overall_status, DiagnosticStatus::Healthy);
    assert_eq!(report.stages.len(), 7);

    // Localhost/local TLD with not_configured inbound firewall rules stays Healthy (loopback)
    let mut local_unconfigured = healthy_observations();
    local_unconfigured.firewall_snapshot.port80_state = "not_configured".to_string();
    local_unconfigured.firewall_snapshot.port443_state = "not_configured".to_string();
    let local_report = synthesize_network_diagnostic_report(local_unconfigured);
    assert_eq!(local_report.overall_status, DiagnosticStatus::Healthy);
    let fw_stage = local_report
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Firewall)
        .unwrap();
    assert_eq!(fw_stage.summary_code, "firewall.localLoopbackOk");

    // PublicFqdn with not_configured firewall emits Warning
    let mut public_unconfigured = healthy_observations();
    public_unconfigured.domain_kind = DomainKind::PublicFqdn;
    public_unconfigured.firewall_snapshot.port443_state = "not_configured".to_string();
    let pub_report = synthesize_network_diagnostic_report(public_unconfigured);
    assert_eq!(pub_report.overall_status, DiagnosticStatus::Warning);
    let pub_fw = pub_report
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Firewall)
        .unwrap();
    assert_eq!(pub_fw.summary_code, "firewall.unconfigured");
}

#[test]
fn test_synthesize_prioritizes_root_causes() {
    // Inactive route beats everything
    let mut obs = healthy_observations();
    obs.route_status = Some(RouteStatus::Inactive);
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::RouteInactive
    );

    // Stopped gateway
    let mut obs = healthy_observations();
    obs.gateway_snapshot.is_running = false;
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::GatewayNotRunning
    );

    // Firewall blocking
    let mut obs = healthy_observations();
    obs.firewall_snapshot.port443_state = "blocked".to_string();
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::FirewallBlockingGateway
    );

    // Untrusted local CA -> Warning status + TlsUntrustedLocalCa
    let mut obs = healthy_observations();
    obs.tls_details.as_mut().unwrap().os_trusted = false;
    let untrusted = synthesize_network_diagnostic_report(obs);
    assert_eq!(
        untrusted.root_cause_code,
        RootCauseCode::TlsUntrustedLocalCa
    );
    assert_eq!(untrusted.overall_status, DiagnosticStatus::Warning);

    // Backend unreachable -> BackendUnreachable
    let mut obs = healthy_observations();
    obs.backend_probe.as_mut().unwrap().is_reachable = false;
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::BackendUnreachable
    );

    // HTTP 502 with reachable backend -> HttpUpstreamError
    let mut obs = healthy_observations();
    obs.http_details.as_mut().unwrap().status_code = Some(502);
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::HttpUpstreamError
    );
}

#[test]
fn test_http_only_route_skips_tls_stage() {
    let mut obs = healthy_observations();
    obs.tls_mode = TlsMode::Disabled;
    obs.tls_details = None;
    obs.http_details.as_mut().unwrap().scheme = "http".to_string();
    obs.http_details.as_mut().unwrap().port = 80;

    let report = synthesize_network_diagnostic_report(obs);
    assert_eq!(report.root_cause_code, RootCauseCode::AllHealthy);
    let tls_stage = report
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Tls)
        .unwrap();
    assert_eq!(tls_stage.status, DiagnosticStatus::Skipped);
}

#[test]
fn test_redact_route_headers_masks_sensitive_values() {
    let rules = vec![
        HeaderRule::new(
            "Authorization",
            "Bearer super-secret-jwt",
            HeaderDirection::Request,
        ),
        HeaderRule::new("X-Api-Key", "my-secret-key", HeaderDirection::Request),
        HeaderRule::new("X-Custom-Env", "staging", HeaderDirection::Request),
        HeaderRule::new("Set-Cookie", "sid=abc123", HeaderDirection::Response),
        HeaderRule::new("X-CSRF-Protection", "csrf_val_1", HeaderDirection::Request),
        HeaderRule::new("X-Session-Id", "sess_42", HeaderDirection::Request),
        HeaderRule::new(
            "X-Webhook-Signature",
            "sha256=deadbeef",
            HeaderDirection::Request,
        ),
    ];
    let redacted = redact_route_headers_for_bundle(&rules);
    assert_eq!(
        redacted[0],
        ("Authorization".to_string(), "[REDACTED]".to_string())
    );
    assert_eq!(
        redacted[1],
        ("X-Api-Key".to_string(), "[REDACTED]".to_string())
    );
    assert_eq!(
        redacted[2],
        ("X-Custom-Env".to_string(), "staging".to_string())
    );
    assert_eq!(
        redacted[3],
        ("Set-Cookie".to_string(), "[REDACTED]".to_string())
    );
    assert_eq!(
        redacted[4],
        ("X-CSRF-Protection".to_string(), "[REDACTED]".to_string())
    );
    assert_eq!(
        redacted[5],
        ("X-Session-Id".to_string(), "[REDACTED]".to_string())
    );
    assert_eq!(
        redacted[6],
        ("X-Webhook-Signature".to_string(), "[REDACTED]".to_string())
    );
}

#[test]
fn test_synthesize_multi_fault_priority_and_all_edge_cases() {
    // Multi-fault stacking: verify true priority ordering when multiple faults exist at once.
    let mut obs = healthy_observations();
    obs.http_details.as_mut().unwrap().status_code = Some(502);
    obs.backend_probe.as_mut().unwrap().is_reachable = false;
    obs.tls_details.as_mut().unwrap().is_expired = true;
    obs.tcp_https_443.reachable = false;
    obs.firewall_snapshot.port443_state = "blocked".to_string();
    obs.gateway_snapshot.is_running = false;
    obs.route_status = Some(RouteStatus::Inactive);

    // 1. Inactive wins over all
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::RouteInactive
    );
    // 2. Clear RouteInactive -> GatewayNotRunning wins
    obs.route_status = Some(RouteStatus::Active);
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::GatewayNotRunning
    );
    // 3. Start Gateway -> FirewallBlockingGateway wins over ListenerDown/TLS/Backend/HTTP
    obs.gateway_snapshot.is_running = true;
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::FirewallBlockingGateway
    );
    // 4. Open Firewall -> GatewayListenerDown wins over TLS/Backend/HTTP
    obs.firewall_snapshot.port443_state = "open".to_string();
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::GatewayListenerDown
    );
    // 5. Bring TCP :443 up -> TlsCertExpired wins over Backend/HTTP
    obs.tcp_https_443.reachable = true;
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::TlsCertExpired
    );
    // 6. Fix TLS -> BackendUnreachable wins over HttpUpstreamError
    obs.tls_details.as_mut().unwrap().is_expired = false;
    assert_eq!(
        synthesize_network_diagnostic_report(obs.clone()).root_cause_code,
        RootCauseCode::BackendUnreachable
    );
    // 7. Bring Backend up -> HttpUpstreamError remains
    obs.backend_probe.as_mut().unwrap().is_reachable = true;
    assert_eq!(
        synthesize_network_diagnostic_report(obs).root_cause_code,
        RootCauseCode::HttpUpstreamError
    );

    // Cover remaining RootCauseCodes & stage branches
    // DnsMissingHostsEntry
    let mut missing_hosts = healthy_observations();
    missing_hosts.dns_result.as_mut().unwrap().issues = vec![DnsIssue {
        kind: DnsIssueKind::MissingHostsEntry,
        severity: IssueSeverity::Error,
        message: "missing".to_string(),
        remediation_hint: "add hosts".to_string(),
    }];
    assert_eq!(
        synthesize_network_diagnostic_report(missing_hosts).root_cause_code,
        RootCauseCode::DnsMissingHostsEntry
    );

    // DnsExternalMismatch
    let mut external_dns = healthy_observations();
    external_dns.dns_result.as_mut().unwrap().issues = vec![DnsIssue {
        kind: DnsIssueKind::PointsToExternalIp,
        severity: IssueSeverity::Error,
        message: "ext".to_string(),
        remediation_hint: "fix".to_string(),
    }];
    assert_eq!(
        synthesize_network_diagnostic_report(external_dns).root_cause_code,
        RootCauseCode::DnsExternalMismatch
    );

    // DnsUnresolved (Err)
    let mut err_dns = healthy_observations();
    err_dns.dns_result = Err("timeout".to_string());
    assert_eq!(
        synthesize_network_diagnostic_report(err_dns).root_cause_code,
        RootCauseCode::DnsUnresolved
    );

    // TlsHostnameMismatch & TlsHandshakeFailed
    let mut san_mismatch = healthy_observations();
    san_mismatch.tls_details.as_mut().unwrap().hostname_matches = false;
    assert_eq!(
        synthesize_network_diagnostic_report(san_mismatch).root_cause_code,
        RootCauseCode::TlsHostnameMismatch
    );
    let mut tls_fail = healthy_observations();
    tls_fail.tls_details.as_mut().unwrap().handshake_ok = false;
    tls_fail.http_details = None;
    let tls_fail_report = synthesize_network_diagnostic_report(tls_fail);
    assert_eq!(
        tls_fail_report.root_cause_code,
        RootCauseCode::TlsHandshakeFailed
    );
    let http_stage = tls_fail_report
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Http)
        .unwrap();
    assert_eq!(http_stage.status, DiagnosticStatus::Skipped);
    assert_eq!(http_stage.summary_code, "http.skippedTlsFailed");

    // PublicFqdn healthy summary code + DoH details
    let mut pub_obs = healthy_observations();
    pub_obs.domain = "borg.webdevs.fun".to_string();
    pub_obs.domain_kind = DomainKind::PublicFqdn;
    if let Ok(ref mut dns) = pub_obs.dns_result {
        dns.domain = DomainName::parse("borg.webdevs.fun").unwrap();
        dns.kind = DomainKind::PublicFqdn;
        dns.system_ips = vec!["198.18.1.159".parse().unwrap()];
        dns.a_records = vec!["95.27.15.120".parse().unwrap()];
        dns.public_dns_via_doh = true;
        dns.is_loopback = false;
        dns.expected_ips = vec![];
        dns.issues = vec![DnsIssue {
            kind: DnsIssueKind::VpnFakeIpDetected,
            severity: IssueSeverity::Info,
            message: "TUN Fake-IP".to_string(),
            remediation_hint: String::new(),
        }];
    }
    let pub_rep = synthesize_network_diagnostic_report(pub_obs);
    let dns_stage = pub_rep
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Dns)
        .unwrap();
    assert_eq!(dns_stage.status, DiagnosticStatus::Healthy);
    assert_eq!(dns_stage.summary_code, "dns.okPublic");
    assert_eq!(
        dns_stage.details.get("resolved_via").map(String::as_str),
        Some("doh")
    );
    assert_eq!(
        dns_stage.details.get("system_fake_ip").map(String::as_str),
        Some("198.18.1.159")
    );

    // Firewall skipped (inspected = false) + port 443 blocked under TlsMode::Disabled (ignored)
    let mut fw_http = healthy_observations();
    fw_http.tls_mode = TlsMode::Disabled;
    fw_http.tls_details = None;
    fw_http.http_details.as_mut().unwrap().scheme = "http".to_string();
    fw_http.http_details.as_mut().unwrap().port = 80;
    fw_http.firewall_snapshot.port443_state = "blocked".to_string();
    let fw_http_rep = synthesize_network_diagnostic_report(fw_http);
    assert_eq!(fw_http_rep.root_cause_code, RootCauseCode::AllHealthy);

    let mut fw_uninspected = healthy_observations();
    fw_uninspected.firewall_snapshot.inspected = false;
    let fw_uninspected_rep = synthesize_network_diagnostic_report(fw_uninspected);
    let fw_stage = fw_uninspected_rep
        .stages
        .iter()
        .find(|s| s.stage == DiagnosticStageKind::Firewall)
        .unwrap();
    assert_eq!(fw_stage.status, DiagnosticStatus::Skipped);

    // HTTP 4xx -> Warning overall, RootCauseCode::AllHealthy
    let mut http_404 = healthy_observations();
    http_404.http_details.as_mut().unwrap().status_code = Some(404);
    let rep_404 = synthesize_network_diagnostic_report(http_404);
    assert_eq!(rep_404.overall_status, DiagnosticStatus::Warning);
    assert_eq!(rep_404.root_cause_code, RootCauseCode::AllHealthy);
}
