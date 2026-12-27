//! Application service and deterministic root-cause synthesizer for Network Diagnostics (LOC-0060).

mod in_memory_probe;
#[cfg(test)]
mod tests;

pub use in_memory_probe::InMemoryNetworkProbeAdapter;

use std::collections::BTreeMap;

use crate::domain::diagnostics::{
    DiagnosticStageKind, DiagnosticStageResult, DiagnosticStatus, FirewallStageSnapshot,
    GatewayStageSnapshot, HttpProbeDetails, NetworkDiagnosticReport, RedactedRouteSummary,
    RootCauseCode, TcpProbeOutcome, TlsProbeDetails,
};
use crate::domain::dns::{is_vpn_fake_ip, DnsDiagnosticResult, DomainKind, IssueSeverity};
use crate::domain::models::{BackendProbeResult, HeaderRule, Route, RouteStatus, TlsMode};

/// Returns true when a custom HTTP header name is sensitive and its value should be redacted.
#[must_use]
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name
        .trim()
        .trim_start_matches(['+', '-', '?'])
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-access-token"
            | "api-key"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("credential")
        || lower.contains("cookie")
        || lower.contains("auth")
        || lower.contains("key")
        || lower.contains("session")
        || lower.contains("jwt")
        || lower.contains("bearer")
        || lower.contains("signature")
        || lower.contains("hmac")
        || lower.contains("csrf")
        || lower.contains("xsrf")
        || lower.contains("private")
}

/// Masks values of potentially sensitive custom route headers before exporting a diagnostic bundle.
#[must_use]
pub fn redact_route_headers_for_bundle(headers: &[HeaderRule]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|rule| {
            let value = if is_sensitive_header_name(&rule.name) {
                "[REDACTED]".to_string()
            } else {
                rule.value.clone()
            };
            (rule.name.clone(), value)
        })
        .collect()
}

/// Builds a structurally redacted route summary safe for diagnostic export.
#[must_use]
pub fn build_redacted_route_summary(route: &Route) -> RedactedRouteSummary {
    RedactedRouteSummary {
        id: route.id.to_string(),
        domain: route.domain.as_str().to_string(),
        target: route.target.address(),
        tls_mode: route.tls_mode,
        status: route.status,
        websocket_support: route.websocket_support,
        custom_headers: redact_route_headers_for_bundle(&route.custom_headers),
    }
}

/// Collected raw probe observations consumed by `synthesize_network_diagnostic_report`.
#[derive(Debug, Clone)]
pub struct NetworkDiagnosticObservations {
    pub id: String,
    pub checked_at_epoch_s: u64,
    pub total_duration_ms: u64,
    pub domain: String,
    pub route_id: Option<String>,
    pub domain_kind: DomainKind,
    pub tls_mode: TlsMode,
    pub route_status: Option<RouteStatus>,
    pub dns_result: Result<DnsDiagnosticResult, String>,
    pub gateway_snapshot: GatewayStageSnapshot,
    pub firewall_snapshot: FirewallStageSnapshot,
    pub tcp_http_80: TcpProbeOutcome,
    pub tcp_https_443: TcpProbeOutcome,
    pub tls_details: Option<TlsProbeDetails>,
    pub http_details: Option<HttpProbeDetails>,
    pub backend_probe: Option<BackendProbeResult>,
}

fn is_port_state_blocked(state: &str) -> bool {
    state.eq_ignore_ascii_case("blocked")
}

/// Deterministic synthesis of the 7 diagnostic stages and most likely root cause.
#[must_use]
pub fn synthesize_network_diagnostic_report(
    obs: NetworkDiagnosticObservations,
) -> NetworkDiagnosticReport {
    let mut stages = Vec::with_capacity(7);

    // 1. DNS stage
    let (dns_stage, dns_details, dns_root_cause) = match obs.dns_result {
        Ok(dns) => {
            let mut details = BTreeMap::new();
            details.insert(
                "query_status".to_string(),
                format!("{:?}", dns.query_status),
            );
            details.insert("domain_kind".to_string(), dns.kind.to_string());
            details.insert("is_loopback".to_string(), dns.is_loopback.to_string());
            if !dns.a_records.is_empty() {
                let ips: Vec<String> = dns.a_records.iter().map(ToString::to_string).collect();
                details.insert("a_records".to_string(), ips.join(", "));
            }
            if !dns.aaaa_records.is_empty() {
                let ips: Vec<String> = dns.aaaa_records.iter().map(ToString::to_string).collect();
                details.insert("aaaa_records".to_string(), ips.join(", "));
            }
            let fake_ips: Vec<String> = dns
                .system_ips
                .iter()
                .filter(|ip| is_vpn_fake_ip(**ip))
                .map(ToString::to_string)
                .collect();
            if !fake_ips.is_empty() {
                details.insert("system_fake_ip".to_string(), fake_ips.join(", "));
            }
            if dns.public_dns_via_doh {
                details.insert("resolved_via".to_string(), "doh".to_string());
            }
            details.insert(
                "hosts_matches".to_string(),
                dns.hosts_file.matching_entries.len().to_string(),
            );

            let has_error = dns
                .issues
                .iter()
                .any(|i| i.severity == IssueSeverity::Error);
            let has_warning = dns
                .issues
                .iter()
                .any(|i| i.severity == IssueSeverity::Warning);
            let missing_hosts = dns
                .issues
                .iter()
                .any(|i| matches!(i.kind, crate::domain::dns::DnsIssueKind::MissingHostsEntry));
            let external_ip = dns.issues.iter().any(|i| {
                matches!(
                    i.kind,
                    crate::domain::dns::DnsIssueKind::PointsToExternalIp
                        | crate::domain::dns::DnsIssueKind::HostsFileMismatch
                )
            });

            let status = if has_error {
                DiagnosticStatus::Error
            } else if has_warning {
                DiagnosticStatus::Warning
            } else {
                DiagnosticStatus::Healthy
            };

            let (summary_code, summary, remediation_codes, cause) = if missing_hosts && has_error {
                (
                    "dns.missingHosts".to_string(),
                    format!(
                        "Domain '{}' requires a hosts file entry pointing to 127.0.0.1",
                        obs.domain
                    ),
                    vec!["add_hosts_entry".to_string()],
                    Some(RootCauseCode::DnsMissingHostsEntry),
                )
            } else if external_ip && (has_error || has_warning) {
                (
                    "dns.externalMismatch".to_string(),
                    format!("Domain '{}' does not resolve to local loopback", obs.domain),
                    vec!["verify_hosts_or_dns".to_string()],
                    if has_error {
                        Some(RootCauseCode::DnsExternalMismatch)
                    } else {
                        None
                    },
                )
            } else if has_error {
                (
                    "dns.unresolved".to_string(),
                    format!("DNS resolution failed for '{}'", obs.domain),
                    vec!["check_dns_or_hosts".to_string()],
                    Some(RootCauseCode::DnsUnresolved),
                )
            } else if has_warning {
                (
                    "dns.warning".to_string(),
                    format!("DNS resolved with warnings ({} ms)", dns.latency_ms),
                    vec!["review_dns_findings".to_string()],
                    None,
                )
            } else if dns.kind == DomainKind::PublicFqdn && !dns.is_loopback {
                (
                    "dns.okPublic".to_string(),
                    format!("Public DNS resolved in {} ms", dns.latency_ms),
                    Vec::new(),
                    None,
                )
            } else {
                (
                    "dns.ok".to_string(),
                    format!("Resolved locally in {} ms", dns.latency_ms),
                    Vec::new(),
                    None,
                )
            };

            let stage = DiagnosticStageResult {
                stage: DiagnosticStageKind::Dns,
                status,
                latency_ms: Some(dns.latency_ms),
                summary_code,
                summary,
                details,
                remediation_codes,
            };
            (stage, Some(dns), cause)
        }
        Err(err) => {
            let mut details = BTreeMap::new();
            details.insert("error".to_string(), err.clone());
            (
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Dns,
                    status: DiagnosticStatus::Error,
                    latency_ms: None,
                    summary_code: "dns.error".to_string(),
                    summary: format!("DNS diagnostic probe failed: {err}"),
                    details,
                    remediation_codes: vec!["check_dns_or_hosts".to_string()],
                },
                None,
                Some(RootCauseCode::DnsUnresolved),
            )
        }
    };
    stages.push(dns_stage);

    // 2. Gateway stage
    let route_inactive = obs.route_status == Some(RouteStatus::Inactive);
    let mut gw_details = BTreeMap::new();
    gw_details.insert(
        "installed".to_string(),
        obs.gateway_snapshot.is_installed.to_string(),
    );
    gw_details.insert(
        "running".to_string(),
        obs.gateway_snapshot.is_running.to_string(),
    );
    gw_details.insert(
        "admin_api".to_string(),
        obs.gateway_snapshot.admin_api_reachable.to_string(),
    );
    gw_details.insert(
        "route_configured".to_string(),
        obs.gateway_snapshot.route_configured.to_string(),
    );
    if let Some(ref ver) = obs.gateway_snapshot.version {
        gw_details.insert("version".to_string(), ver.clone());
    }

    let (gw_status, gw_code, gw_summary, gw_remediation) = if !obs.gateway_snapshot.is_installed {
        (
            DiagnosticStatus::Error,
            "gateway.notInstalled".to_string(),
            "Caddy Gateway binary was not found".to_string(),
            vec!["start_gateway".to_string()],
        )
    } else if !obs.gateway_snapshot.is_running {
        (
            DiagnosticStatus::Error,
            "gateway.stopped".to_string(),
            "Caddy Gateway is stopped".to_string(),
            vec!["start_gateway".to_string()],
        )
    } else if route_inactive {
        (
            DiagnosticStatus::Warning,
            "gateway.routeInactive".to_string(),
            "Gateway is running, but this route is disabled in LocOps".to_string(),
            vec!["enable_route".to_string()],
        )
    } else if !obs.gateway_snapshot.admin_api_reachable {
        (
            DiagnosticStatus::Warning,
            "gateway.adminUnavailable".to_string(),
            "Caddy process is running, but Admin API (:2019) is unreachable".to_string(),
            vec!["inspect_gateway_service".to_string()],
        )
    } else {
        (
            DiagnosticStatus::Healthy,
            "gateway.ok".to_string(),
            "Caddy Gateway and Admin API are healthy".to_string(),
            Vec::new(),
        )
    };

    stages.push(DiagnosticStageResult {
        stage: DiagnosticStageKind::Gateway,
        status: gw_status,
        latency_ms: None,
        summary_code: gw_code,
        summary: gw_summary,
        details: gw_details,
        remediation_codes: gw_remediation,
    });

    // 3. Firewall stage
    let https_expected = !matches!(obs.tls_mode, TlsMode::Disabled);
    let port80_blocked = is_port_state_blocked(&obs.firewall_snapshot.port80_state);
    let port443_blocked = is_port_state_blocked(&obs.firewall_snapshot.port443_state);
    let has_external_block = !obs.firewall_snapshot.external_blocking_rules.is_empty();
    let has_custom_port_block = !obs.firewall_snapshot.route_custom_ports_blocked.is_empty();

    let mut fw_details = BTreeMap::new();
    fw_details.insert(
        "port_80".to_string(),
        obs.firewall_snapshot.port80_state.clone(),
    );
    fw_details.insert(
        "port_443".to_string(),
        obs.firewall_snapshot.port443_state.clone(),
    );
    if has_external_block {
        fw_details.insert(
            "external_blocking_rules".to_string(),
            obs.firewall_snapshot.external_blocking_rules.join(", "),
        );
    }
    if has_custom_port_block {
        let ports: Vec<String> = obs
            .firewall_snapshot
            .route_custom_ports_blocked
            .iter()
            .map(ToString::to_string)
            .collect();
        fw_details.insert("custom_ports_blocked".to_string(), ports.join(", "));
    }

    let relevant_port_blocked = port80_blocked
        || (https_expected && port443_blocked)
        || has_external_block
        || has_custom_port_block;

    let is_local_domain = matches!(
        obs.domain_kind,
        DomainKind::Localhost | DomainKind::LocalTld
    );
    let port_unconfigured = (https_expected
        && obs.firewall_snapshot.port443_state == "not_configured")
        || obs.firewall_snapshot.port80_state == "not_configured";

    let (fw_status, fw_code, fw_summary, fw_remediation) = if !obs.firewall_snapshot.inspected {
        (
            DiagnosticStatus::Skipped,
            "firewall.skipped".to_string(),
            obs.firewall_snapshot.details.clone(),
            Vec::new(),
        )
    } else if relevant_port_blocked {
        (
            DiagnosticStatus::Error,
            "firewall.blocked".to_string(),
            obs.firewall_snapshot.details.clone(),
            vec!["open_firewall_ports".to_string()],
        )
    } else if port_unconfigured && is_local_domain {
        (
            DiagnosticStatus::Healthy,
            "firewall.localLoopbackOk".to_string(),
            "Local loopback traffic does not require inbound LAN firewall rules".to_string(),
            Vec::new(),
        )
    } else if port_unconfigured {
        (
            DiagnosticStatus::Warning,
            "firewall.unconfigured".to_string(),
            obs.firewall_snapshot.details.clone(),
            vec!["review_firewall_rules".to_string()],
        )
    } else {
        (
            DiagnosticStatus::Healthy,
            "firewall.ok".to_string(),
            obs.firewall_snapshot.details.clone(),
            Vec::new(),
        )
    };

    stages.push(DiagnosticStageResult {
        stage: DiagnosticStageKind::Firewall,
        status: fw_status,
        latency_ms: None,
        summary_code: fw_code,
        summary: fw_summary,
        details: fw_details,
        remediation_codes: fw_remediation,
    });

    // 4. TCP Gateway Listeners stage
    let mut tcp_details = BTreeMap::new();
    tcp_details.insert("port_80".to_string(), obs.tcp_http_80.reachable.to_string());
    tcp_details.insert(
        "port_443".to_string(),
        obs.tcp_https_443.reachable.to_string(),
    );
    let primary_tcp_reachable = if https_expected {
        obs.tcp_https_443.reachable
    } else {
        obs.tcp_http_80.reachable
    };
    let primary_tcp_latency = if https_expected {
        obs.tcp_https_443.latency_ms.or(obs.tcp_http_80.latency_ms)
    } else {
        obs.tcp_http_80.latency_ms
    };
    let (tcp_status, tcp_code, tcp_summary, tcp_remediation) = if primary_tcp_reachable {
        (
            DiagnosticStatus::Healthy,
            "tcp.ok".to_string(),
            format!(
                "Loopback gateway listener {} is accepting connections",
                if https_expected { ":443" } else { ":80" }
            ),
            Vec::new(),
        )
    } else {
        (
            DiagnosticStatus::Error,
            "tcp.listenerDown".to_string(),
            format!(
                "Loopback gateway listener {} is unreachable",
                if https_expected { ":443" } else { ":80" }
            ),
            vec![
                "start_gateway".to_string(),
                "check_port_conflicts".to_string(),
            ],
        )
    };

    stages.push(DiagnosticStageResult {
        stage: DiagnosticStageKind::TcpGateway,
        status: tcp_status,
        latency_ms: primary_tcp_latency,
        summary_code: tcp_code,
        summary: tcp_summary,
        details: tcp_details,
        remediation_codes: tcp_remediation,
    });

    // 5. TLS stage
    let mut tls_root_cause: Option<RootCauseCode> = None;
    let tls_stage = if !https_expected {
        DiagnosticStageResult {
            stage: DiagnosticStageKind::Tls,
            status: DiagnosticStatus::Skipped,
            latency_ms: None,
            summary_code: "tls.skippedHttpOnly".to_string(),
            summary: "TLS disabled (route uses HTTP only)".to_string(),
            details: BTreeMap::new(),
            remediation_codes: Vec::new(),
        }
    } else if let Some(ref tls) = obs.tls_details {
        let mut details = BTreeMap::new();
        details.insert("sni".to_string(), tls.sni_domain.clone());
        if let Some(ref v) = tls.tls_version {
            details.insert("version".to_string(), v.clone());
        }
        if let Some(ref cn) = tls.cert_subject_cn {
            details.insert("subject_cn".to_string(), cn.clone());
        }
        if let Some(ref issuer) = tls.cert_issuer {
            details.insert("issuer".to_string(), issuer.clone());
        }
        if !tls.cert_sans.is_empty() {
            details.insert("sans".to_string(), tls.cert_sans.join(", "));
        }
        if let Some(days) = tls.days_until_expiry {
            details.insert("days_until_expiry".to_string(), days.to_string());
        }
        details.insert(
            "hostname_matches".to_string(),
            tls.hostname_matches.to_string(),
        );
        details.insert("os_trusted".to_string(), tls.os_trusted.to_string());
        details.insert(
            "is_caddy_local_ca".to_string(),
            tls.is_caddy_local_ca.to_string(),
        );

        if !tls.handshake_ok {
            tls_root_cause = Some(RootCauseCode::TlsHandshakeFailed);
            if let Some(ref e) = tls.error {
                details.insert("error".to_string(), e.clone());
            }
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Error,
                latency_ms: tls.latency_ms,
                summary_code: "tls.handshakeFailed".to_string(),
                summary: tls
                    .error
                    .clone()
                    .unwrap_or_else(|| "TLS handshake failed".to_string()),
                details,
                remediation_codes: vec!["inspect_gateway_tls".to_string()],
            }
        } else if tls.is_expired {
            tls_root_cause = Some(RootCauseCode::TlsCertExpired);
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Error,
                latency_ms: tls.latency_ms,
                summary_code: "tls.expired".to_string(),
                summary: "Presented TLS certificate is expired".to_string(),
                details,
                remediation_codes: vec!["renew_or_replace_cert".to_string()],
            }
        } else if !tls.hostname_matches {
            tls_root_cause = Some(RootCauseCode::TlsHostnameMismatch);
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Error,
                latency_ms: tls.latency_ms,
                summary_code: "tls.hostnameMismatch".to_string(),
                summary: format!("Certificate does not cover hostname '{}'", tls.sni_domain),
                details,
                remediation_codes: vec!["check_route_tls_cert".to_string()],
            }
        } else if tls.is_caddy_local_ca && !tls.os_trusted {
            tls_root_cause = Some(RootCauseCode::TlsUntrustedLocalCa);
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Warning,
                latency_ms: tls.latency_ms,
                summary_code: "tls.untrustedLocalCa".to_string(),
                summary: "Caddy Local CA root certificate is not trusted by the OS".to_string(),
                details,
                remediation_codes: vec!["trust_caddy_local_ca".to_string()],
            }
        } else if !tls.os_trusted {
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Warning,
                latency_ms: tls.latency_ms,
                summary_code: "tls.untrustedRoot".to_string(),
                summary: "Certificate issuer is not in the trusted OS root store".to_string(),
                details,
                remediation_codes: vec!["trust_certificate_root".to_string()],
            }
        } else {
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Tls,
                status: DiagnosticStatus::Healthy,
                latency_ms: tls.latency_ms,
                summary_code: "tls.ok".to_string(),
                summary: format!(
                    "{} verified ({})",
                    tls.tls_version.as_deref().unwrap_or("TLS"),
                    tls.cert_subject_cn.as_deref().unwrap_or(&tls.sni_domain)
                ),
                details,
                remediation_codes: Vec::new(),
            }
        }
    } else {
        DiagnosticStageResult {
            stage: DiagnosticStageKind::Tls,
            status: DiagnosticStatus::Error,
            latency_ms: None,
            summary_code: "tls.notRun".to_string(),
            summary: "TLS probe did not complete".to_string(),
            details: BTreeMap::new(),
            remediation_codes: vec!["inspect_gateway_tls".to_string()],
        }
    };
    stages.push(tls_stage);

    // 6. HTTP / HTTPS Probe stage
    let http_stage = if let Some(ref http) = obs.http_details {
        let mut details = BTreeMap::new();
        details.insert("scheme".to_string(), http.scheme.clone());
        details.insert("method".to_string(), http.method.clone());
        details.insert("via_gateway".to_string(), http.via_gateway.to_string());
        if let Some(code) = http.status_code {
            details.insert("status_code".to_string(), code.to_string());
        }
        if let Some(ref server) = http.server_header {
            details.insert("server".to_string(), server.clone());
        }
        if let Some(ref loc) = http.redirect_location {
            details.insert("location".to_string(), loc.clone());
        }
        if let Some(ref err) = http.error {
            details.insert("error".to_string(), err.clone());
        }

        if let Some(code) = http.status_code {
            if code >= 500 {
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Http,
                    status: DiagnosticStatus::Error,
                    latency_ms: http.latency_ms,
                    summary_code: "http.serverError".to_string(),
                    summary: format!(
                        "{} {} returned HTTP {} {}",
                        http.method,
                        http.scheme.to_ascii_uppercase(),
                        code,
                        http.status_reason.as_deref().unwrap_or("")
                    )
                    .trim()
                    .to_string(),
                    details,
                    remediation_codes: vec!["check_backend_and_gateway_logs".to_string()],
                }
            } else if code >= 400 {
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Http,
                    status: DiagnosticStatus::Warning,
                    latency_ms: http.latency_ms,
                    summary_code: "http.clientStatus".to_string(),
                    summary: format!(
                        "Gateway responded with HTTP {} {}",
                        code,
                        http.status_reason.as_deref().unwrap_or("")
                    )
                    .trim()
                    .to_string(),
                    details,
                    remediation_codes: vec!["verify_route_and_app_paths".to_string()],
                }
            } else {
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Http,
                    status: DiagnosticStatus::Healthy,
                    latency_ms: http.latency_ms,
                    summary_code: "http.ok".to_string(),
                    summary: format!(
                        "{} {} responded with HTTP {} ({} ms)",
                        http.method,
                        http.scheme.to_ascii_uppercase(),
                        code,
                        http.latency_ms.unwrap_or(0)
                    ),
                    details,
                    remediation_codes: Vec::new(),
                }
            }
        } else {
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Http,
                status: DiagnosticStatus::Error,
                latency_ms: http.latency_ms,
                summary_code: "http.requestFailed".to_string(),
                summary: http
                    .error
                    .clone()
                    .unwrap_or_else(|| "HTTP probe failed to receive response".to_string()),
                details,
                remediation_codes: vec!["inspect_gateway_service".to_string()],
            }
        }
    } else {
        let tls_failed =
            https_expected && obs.tls_details.as_ref().is_some_and(|t| !t.handshake_ok);
        if primary_tcp_reachable && tls_failed {
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Http,
                status: DiagnosticStatus::Skipped,
                latency_ms: None,
                summary_code: "http.skippedTlsFailed".to_string(),
                summary: "HTTP probe was skipped because the TLS handshake failed".to_string(),
                details: BTreeMap::new(),
                remediation_codes: vec!["inspect_gateway_tls".to_string()],
            }
        } else {
            DiagnosticStageResult {
                stage: DiagnosticStageKind::Http,
                status: if !primary_tcp_reachable {
                    DiagnosticStatus::Error
                } else {
                    DiagnosticStatus::Skipped
                },
                latency_ms: None,
                summary_code: "http.skipped".to_string(),
                summary: "HTTP probe was skipped because the gateway listener is unreachable"
                    .to_string(),
                details: BTreeMap::new(),
                remediation_codes: if !primary_tcp_reachable {
                    vec!["start_gateway".to_string()]
                } else {
                    Vec::new()
                },
            }
        }
    };
    stages.push(http_stage);

    // 7. Backend Upstream Probe stage
    let backend_reachable_flag = obs.backend_probe.as_ref().map(|b| b.is_reachable);
    let backend_stage = match obs.backend_probe {
        Some(probe) => {
            let mut details = BTreeMap::new();
            details.insert("target".to_string(), probe.target.address());
            details.insert("reachable".to_string(), probe.is_reachable.to_string());
            details.insert("message".to_string(), probe.message.clone());

            if probe.is_reachable {
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Backend,
                    status: DiagnosticStatus::Healthy,
                    latency_ms: probe.latency_ms,
                    summary_code: "backend.ok".to_string(),
                    summary: format!(
                        "Backend {} is accepting connections ({} ms)",
                        probe.target.address(),
                        probe.latency_ms.unwrap_or(0)
                    ),
                    details,
                    remediation_codes: Vec::new(),
                }
            } else {
                DiagnosticStageResult {
                    stage: DiagnosticStageKind::Backend,
                    status: DiagnosticStatus::Error,
                    latency_ms: probe.latency_ms,
                    summary_code: "backend.unreachable".to_string(),
                    summary: format!("Backend {} is unreachable", probe.target.address()),
                    details,
                    remediation_codes: vec!["start_upstream_service".to_string()],
                }
            }
        }
        None => DiagnosticStageResult {
            stage: DiagnosticStageKind::Backend,
            status: DiagnosticStatus::Skipped,
            latency_ms: None,
            summary_code: "backend.none".to_string(),
            summary: "No upstream backend configured for standalone domain check".to_string(),
            details: BTreeMap::new(),
            remediation_codes: Vec::new(),
        },
    };
    stages.push(backend_stage);

    // Compute deterministic RootCauseCode in priority order
    let http_status_code = obs.http_details.as_ref().and_then(|h| h.status_code);
    let http_failed = obs
        .http_details
        .as_ref()
        .is_some_and(|h| h.status_code.is_none() || h.status_code.is_some_and(|c| c >= 500));

    let (root_cause_code, root_cause_summary, remediation_codes) = if route_inactive {
        (
            RootCauseCode::RouteInactive,
            format!(
                "Route '{}' is configured in LocOps but currently disabled",
                obs.domain
            ),
            vec!["enable_route".to_string()],
        )
    } else if !obs.gateway_snapshot.is_installed || !obs.gateway_snapshot.is_running {
        (
            RootCauseCode::GatewayNotRunning,
            "Caddy Gateway service is not running".to_string(),
            vec!["start_gateway".to_string()],
        )
    } else if let Some(dns_cause) = dns_root_cause {
        let hint = match dns_cause {
            RootCauseCode::DnsMissingHostsEntry => vec!["add_hosts_entry".to_string()],
            RootCauseCode::DnsExternalMismatch => vec!["verify_hosts_or_dns".to_string()],
            _ => vec!["check_dns_or_hosts".to_string()],
        };
        (
            dns_cause,
            format!("Domain '{}' failed local DNS resolution", obs.domain),
            hint,
        )
    } else if relevant_port_blocked {
        (
            RootCauseCode::FirewallBlockingGateway,
            "Firewall rule is blocking required Gateway or route ports".to_string(),
            vec!["open_firewall_ports".to_string()],
        )
    } else if !primary_tcp_reachable {
        (
            RootCauseCode::GatewayListenerDown,
            format!(
                "Caddy is running, but local listener {} is not accepting TCP connections",
                if https_expected { ":443" } else { ":80" }
            ),
            vec![
                "start_gateway".to_string(),
                "check_port_conflicts".to_string(),
            ],
        )
    } else if let Some(tls_cause) = tls_root_cause {
        let (msg, hints) = match tls_cause {
            RootCauseCode::TlsCertExpired => (
                "Presented TLS certificate has expired".to_string(),
                vec!["renew_or_replace_cert".to_string()],
            ),
            RootCauseCode::TlsHostnameMismatch => (
                format!("Presented TLS certificate does not cover '{}'", obs.domain),
                vec!["check_route_tls_cert".to_string()],
            ),
            RootCauseCode::TlsUntrustedLocalCa => (
                "HTTPS works, but the Caddy Local CA root certificate is not trusted by the OS"
                    .to_string(),
                vec!["trust_caddy_local_ca".to_string()],
            ),
            _ => (
                "TLS handshake failed on local HTTPS listener".to_string(),
                vec!["inspect_gateway_tls".to_string()],
            ),
        };
        (tls_cause, msg, hints)
    } else if backend_reachable_flag == Some(false) {
        (
            RootCauseCode::BackendUnreachable,
            "Gateway responded, but the local upstream backend service is unreachable".to_string(),
            vec!["start_upstream_service".to_string()],
        )
    } else if http_failed {
        (
            RootCauseCode::HttpUpstreamError,
            match http_status_code {
                Some(code) => format!("Gateway HTTP probe returned server error status {code}"),
                None => "Gateway HTTP probe failed to receive a valid response".to_string(),
            },
            vec!["check_backend_and_gateway_logs".to_string()],
        )
    } else {
        (
            RootCauseCode::AllHealthy,
            format!("All diagnostic checks passed for '{}'", obs.domain),
            Vec::new(),
        )
    };

    let overall_status = if stages.iter().any(|s| s.status == DiagnosticStatus::Error) {
        DiagnosticStatus::Error
    } else if stages.iter().any(|s| s.status == DiagnosticStatus::Warning) {
        DiagnosticStatus::Warning
    } else {
        DiagnosticStatus::Healthy
    };

    NetworkDiagnosticReport {
        id: obs.id,
        checked_at_epoch_s: obs.checked_at_epoch_s,
        domain: obs.domain,
        route_id: obs.route_id,
        domain_kind: obs.domain_kind,
        tls_mode: obs.tls_mode,
        overall_status,
        root_cause_code,
        root_cause_summary,
        remediation_codes,
        stages,
        dns_details,
        tls_details: obs.tls_details,
        http_details: obs.http_details,
        gateway_snapshot: obs.gateway_snapshot,
        firewall_snapshot: obs.firewall_snapshot,
        total_duration_ms: obs.total_duration_ms,
    }
}
