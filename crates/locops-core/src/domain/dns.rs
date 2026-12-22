//! Domain entities and value objects for DNS diagnostics and Domain Registry (LOC-0040).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::domain::models::{DomainName, ProjectId, RouteId};

/// Semantic category and TLD classification of a domain name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    /// RFC 6761 special-use loopback domain (`localhost` or `*.localhost`).
    /// Guaranteed to resolve to loopback (127.0.0.1 / ::1) without hosts file edits.
    Localhost,
    /// Dedicated local-only TLD (e.g. `.local`, `.test`, `.internal`, `.locops`, `.home.arpa`).
    /// Requires local resolver or hosts file mapping.
    LocalTld,
    /// Standard public fully-qualified domain name (e.g. `.com`, `.dev`, `.org`).
    /// Resolves through public DNS infrastructure unless overridden in hosts.
    PublicFqdn,
}

impl DomainKind {
    /// Classifies a DomainName according to standard TLD rules.
    #[must_use]
    pub fn classify(domain: &DomainName) -> Self {
        let name = domain.as_str();
        if name == "localhost" || name.ends_with(".localhost") {
            Self::Localhost
        } else if name.ends_with(".local")
            || name.ends_with(".test")
            || name.ends_with(".internal")
            || name.ends_with(".locops")
            || name.ends_with(".home.arpa")
            || name.ends_with(".invalid")
            || name.ends_with(".example")
        {
            Self::LocalTld
        } else {
            Self::PublicFqdn
        }
    }
}

impl fmt::Display for DomainKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Localhost => write!(f, "localhost"),
            Self::LocalTld => write!(f, "local_tld"),
            Self::PublicFqdn => write!(f, "public_fqdn"),
        }
    }
}

/// Standard DNS Resource Record query type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    /// IPv4 host address record (RFC 1035).
    A,
    /// IPv6 host address record (RFC 3596).
    Aaaa,
    /// Canonical name record for aliases (RFC 1035).
    Cname,
}

impl fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A => write!(f, "A"),
            Self::Aaaa => write!(f, "AAAA"),
            Self::Cname => write!(f, "CNAME"),
        }
    }
}

/// An individual resolved DNS Resource Record with optional TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DnsRecord {
    /// Resolved IPv4 address.
    A {
        ip: Ipv4Addr,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl_s: Option<u32>,
    },
    /// Resolved IPv6 address.
    Aaaa {
        ip: Ipv6Addr,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl_s: Option<u32>,
    },
    /// Canonical name target.
    Cname {
        target: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl_s: Option<u32>,
    },
}

/// High-level query completion status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsQueryStatus {
    /// Query completed successfully with one or more records.
    Resolved,
    /// Non-existent domain according to authoritative server (RCODE 3).
    NxDomain,
    /// Domain exists but no records found for the requested type (NODATA).
    NoRecords,
    /// DNS query timed out.
    Timeout,
    /// Server failure or refused query.
    ServerFailure,
    /// Network or local socket transport error.
    NetworkError,
}

/// Severity classification of a DNS diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    /// Informational note (e.g. RFC 6761 special-use loopback confirmation).
    Info,
    /// Warning (e.g. missing hosts entry for local TLD or public IP collision).
    Warning,
    /// Critical failure (e.g. NXDOMAIN or unresolvable domain).
    Error,
}

/// Granular diagnosis category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsIssueKind {
    /// Domain could not be resolved to any IP address.
    NotResolving,
    /// Domain resolves to an external / non-loopback IP address.
    PointsToExternalIp,
    /// Domain is a local TLD but missing from the OS hosts file.
    MissingHostsEntry,
    /// Hosts file entry exists but points to an unexpected IP.
    HostsFileMismatch,
    /// IPv4 and IPv6 addresses disagree or resolve to disparate targets.
    Ipv6Mismatch,
    /// Domain has multiple CNAME hops or loop.
    CnameChain,
    /// Domain is RFC 6761 localhost compliant.
    Rfc6761LoopbackReady,
    /// OS / UDP resolver returned a VPN TUN Fake-IP (`198.18.0.0/15`).
    VpnFakeIpDetected,
}

/// Returns `true` when `ip` falls in the RFC 2544 benchmark range `198.18.0.0/15`
/// commonly used by TUN VPN / proxy clients (Clash, Mihomo, Sing-box, v2rayN) as Fake-IP.
#[must_use]
pub fn is_vpn_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] & 0xfe) == 18
        }
        IpAddr::V6(_) => false,
    }
}

/// A specific diagnostic finding with actionable remediation advice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsIssue {
    pub kind: DnsIssueKind,
    pub severity: IssueSeverity,
    pub message: String,
    pub remediation_hint: String,
}

/// A parsed entry from the local OS `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsFileEntry {
    pub ip: IpAddr,
    pub hostname: String,
    pub line_number: usize,
}

/// Inspection summary of the local OS `hosts` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsFileInspection {
    pub path: String,
    pub exists: bool,
    pub total_entries: usize,
    pub matching_entries: Vec<HostsFileEntry>,
}

/// Live TCP socket probe results for the associated upstream backend and local Caddy listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointProbeReport {
    pub target_address: String,
    pub target_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_error: Option<String>,
    pub gateway_http_reachable: bool,
    pub gateway_https_reachable: bool,
}

/// Complete diagnostic report synthesizing DNS, OS resolution, hosts file state, and TCP probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsDiagnosticResult {
    pub domain: DomainName,
    pub kind: DomainKind,
    pub query_status: DnsQueryStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_ips: Vec<IpAddr>,
    pub a_records: Vec<Ipv4Addr>,
    pub aaaa_records: Vec<Ipv6Addr>,
    pub cname_records: Vec<String>,
    #[serde(default)]
    pub public_dns_via_doh: bool,
    pub is_loopback: bool,
    pub matches_expected_ip: bool,
    pub expected_ips: Vec<IpAddr>,
    pub hosts_file: HostsFileInspection,
    pub issues: Vec<DnsIssue>,
    pub latency_ms: u64,
    pub checked_at_epoch_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_probe: Option<EndpointProbeReport>,
}

impl DnsDiagnosticResult {
    /// Returns true if there are no Error-severity issues.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        !self
            .issues
            .iter()
            .any(|issue| issue.severity == IssueSeverity::Error)
    }
}

/// A managed domain registry entry tracking domain identity and routing assignments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRegistryEntry {
    pub domain: DomainName,
    pub kind: DomainKind,
    pub expected_ip: Option<IpAddr>,
    pub assigned_route_id: Option<RouteId>,
    pub assigned_project_id: Option<ProjectId>,
    pub notes: Option<String>,
    pub created_at_epoch_s: u64,
    pub last_diagnostic: Option<DnsDiagnosticResult>,
}

impl DomainRegistryEntry {
    /// Creates a new DomainRegistryEntry.
    #[must_use]
    pub fn new(
        domain: DomainName,
        expected_ip: Option<IpAddr>,
        assigned_route_id: Option<RouteId>,
        assigned_project_id: Option<ProjectId>,
        notes: Option<String>,
        created_at_epoch_s: u64,
    ) -> Self {
        let kind = DomainKind::classify(&domain);
        Self {
            domain,
            kind,
            expected_ip,
            assigned_route_id,
            assigned_project_id,
            notes,
            created_at_epoch_s,
            last_diagnostic: None,
        }
    }
}
