//! Domain models for end-to-end Network Diagnostics and redacted bundle export (LOC-0060).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::domain::dns::{DnsDiagnosticResult, DomainKind};
use crate::domain::models::{RouteStatus, TlsMode};

/// Canonical pipeline stage identifier for end-to-end network diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStageKind {
    Dns,
    Gateway,
    Firewall,
    TcpGateway,
    Tls,
    Http,
    Backend,
}

impl fmt::Display for DiagnosticStageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Dns => "dns",
            Self::Gateway => "gateway",
            Self::Firewall => "firewall",
            Self::TcpGateway => "tcp_gateway",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Backend => "backend",
        };
        write!(f, "{s}")
    }
}

/// Evaluation outcome status for an individual diagnostic stage or overall report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStatus {
    Healthy,
    Warning,
    Error,
    Skipped,
}

impl fmt::Display for DiagnosticStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Skipped => "skipped",
        };
        write!(f, "{s}")
    }
}

/// Deterministic machine-readable primary diagnosis code for localized UI rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootCauseCode {
    AllHealthy,
    RouteInactive,
    GatewayNotRunning,
    DnsMissingHostsEntry,
    DnsUnresolved,
    DnsExternalMismatch,
    FirewallBlockingGateway,
    GatewayListenerDown,
    TlsUntrustedLocalCa,
    TlsCertExpired,
    TlsHostnameMismatch,
    TlsHandshakeFailed,
    BackendUnreachable,
    HttpUpstreamError,
}

impl fmt::Display for RootCauseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::AllHealthy => "all_healthy",
            Self::RouteInactive => "route_inactive",
            Self::GatewayNotRunning => "gateway_not_running",
            Self::DnsMissingHostsEntry => "dns_missing_hosts_entry",
            Self::DnsUnresolved => "dns_unresolved",
            Self::DnsExternalMismatch => "dns_external_mismatch",
            Self::FirewallBlockingGateway => "firewall_blocking_gateway",
            Self::GatewayListenerDown => "gateway_listener_down",
            Self::TlsUntrustedLocalCa => "tls_untrusted_local_ca",
            Self::TlsCertExpired => "tls_cert_expired",
            Self::TlsHostnameMismatch => "tls_hostname_mismatch",
            Self::TlsHandshakeFailed => "tls_handshake_failed",
            Self::BackendUnreachable => "backend_unreachable",
            Self::HttpUpstreamError => "http_upstream_error",
        };
        write!(f, "{s}")
    }
}

/// Low-level TCP socket reachability result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpProbeOutcome {
    pub address: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Detailed X.509 & handshake telemetry gathered during a diagnostic TLS connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProbeDetails {
    pub sni_domain: String,
    pub port: u16,
    pub handshake_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_subject_cn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_issuer: Option<String>,
    #[serde(default)]
    pub cert_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_fingerprint_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_epoch_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_epoch_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_until_expiry: Option<i64>,
    pub is_expired: bool,
    pub hostname_matches: bool,
    pub os_trusted: bool,
    pub is_caddy_local_ca: bool,
    pub chain_length: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Bounded HTTP/HTTPS probe telemetry over the local gateway loopback listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProbeDetails {
    pub scheme: String,
    pub host_header: String,
    pub port: u16,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_header: Option<String>,
    pub via_gateway: bool,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of a single stage inside the 7-stage network diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticStageResult {
    pub stage: DiagnosticStageKind,
    pub status: DiagnosticStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub summary_code: String,
    pub summary: String,
    #[serde(default)]
    pub details: BTreeMap<String, String>,
    #[serde(default)]
    pub remediation_codes: Vec<String>,
}

/// Normalized snapshot of Gateway status captured during diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStageSnapshot {
    pub is_installed: bool,
    pub is_running: bool,
    pub admin_api_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub route_configured: bool,
    pub route_active: bool,
}

/// Normalized snapshot of Firewall port status captured during diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStageSnapshot {
    pub port80_state: String,
    pub port443_state: String,
    #[serde(default)]
    pub external_blocking_rules: Vec<String>,
    #[serde(default)]
    pub route_custom_ports_blocked: Vec<u16>,
    pub inspected: bool,
    pub details: String,
}

/// Complete 7-stage network diagnostic report returned to UI and included in redacted bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDiagnosticReport {
    pub id: String,
    pub checked_at_epoch_s: u64,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    pub domain_kind: DomainKind,
    pub tls_mode: TlsMode,
    pub overall_status: DiagnosticStatus,
    pub root_cause_code: RootCauseCode,
    pub root_cause_summary: String,
    #[serde(default)]
    pub remediation_codes: Vec<String>,
    pub stages: Vec<DiagnosticStageResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_details: Option<DnsDiagnosticResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_details: Option<TlsProbeDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_details: Option<HttpProbeDetails>,
    pub gateway_snapshot: GatewayStageSnapshot,
    pub firewall_snapshot: FirewallStageSnapshot,
    pub total_duration_ms: u64,
}

/// Redacted route summary embedded into exported diagnostic bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedRouteSummary {
    pub id: String,
    pub domain: String,
    pub target: String,
    pub tls_mode: TlsMode,
    pub status: RouteStatus,
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<(String, String)>,
}

/// Self-contained redacted diagnostic bundle schema (LOC-0060).
///
/// By construction, contains zero private keys, SecretRef credentials, or sensitive header values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    pub schema_version: u32,
    pub exported_at_epoch_s: u64,
    pub app_version: String,
    pub platform: String,
    pub os_arch: String,
    pub report: NetworkDiagnosticReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_summary: Option<RedactedRouteSummary>,
    #[serde(default)]
    pub recent_logs: Vec<String>,
    pub redaction_applied: bool,
}
