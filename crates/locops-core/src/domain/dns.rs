//! Domain entities and value objects for DNS diagnostics and Domain Registry (LOC-0040).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::domain::app_error::AppError;
use crate::domain::models::{DomainName, ProjectId, RouteId};

/// Start marker delimiting the isolated LocOps-managed block inside the OS `hosts` file.
pub const MANAGED_HOSTS_START_MARKER: &str = "# >>> LocOps Managed Hosts (DO NOT EDIT THIS BLOCK)";
/// End marker delimiting the isolated LocOps-managed block inside the OS `hosts` file.
pub const MANAGED_HOSTS_END_MARKER: &str = "# <<< LocOps Managed Hosts";
/// Strictly allowlisted local TLD suffixes permitted for optional managed `hosts` file entries.
pub const ALLOWED_MANAGED_HOSTS_TLDS: &[&str] =
    &[".local", ".test", ".internal", ".lan", ".home.arpa"];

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
            || name.ends_with(".lan")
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
    #[serde(default)]
    pub is_locops_managed: bool,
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

/// Result status for managed `hosts` file add/remove operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostsMutationStatus {
    Added,
    AlreadyManaged,
    AlreadyExistsExternalLoopback,
    ConflictExternalIp {
        existing_ip: String,
        line_number: usize,
    },
    Removed,
    NotFound,
}

/// Outcome returned after inspecting or mutating a LocOps-managed `hosts` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsMutationOutcome {
    pub domain: String,
    pub status: HostsMutationStatus,
    pub hosts_path: String,
    pub managed_count: usize,
}

/// Snapshot of hostnames currently managed inside the isolated LocOps `hosts` block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedHostsSnapshot {
    pub hosts_path: String,
    pub exists: bool,
    pub entries: Vec<String>,
}

/// Validates that `domain` is safe for optional managed `hosts` file mapping
/// (strict RFC 1123 hostname under an allowlisted local-only TLD, never `localhost`, IP, or public FQDN).
pub fn validate_managed_hosts_domain(domain: &str) -> Result<String, AppError> {
    let trimmed = domain.trim();
    if trimmed.is_empty()
        || trimmed != domain
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('#')
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(AppError::validation(
            "Managed hosts domain contains invalid whitespace, comment, or control characters",
        ));
    }

    let parsed = DomainName::parse(trimmed)?;
    let norm = parsed.as_str().to_ascii_lowercase();
    if norm == "localhost" || norm.ends_with(".localhost") {
        return Err(AppError::validation(
            "localhost and *.localhost resolve automatically via RFC 6761 and cannot be added to hosts",
        ));
    }
    if norm.parse::<IpAddr>().is_ok() {
        return Err(AppError::validation(
            "IP addresses cannot be added as hosts file domain mappings",
        ));
    }

    let allowed = ALLOWED_MANAGED_HOSTS_TLDS
        .iter()
        .any(|tld| norm.ends_with(tld) && norm.len() > tld.len());
    if !allowed {
        return Err(AppError::validation(format!(
            "Only local TLD domains ({}) are permitted for managed hosts entries; got '{norm}'",
            ALLOWED_MANAGED_HOSTS_TLDS.join(", ")
        )));
    }

    Ok(norm)
}

#[derive(Clone, Copy)]
struct ParsedRawLine<'a> {
    text: &'a str,
    had_cr: bool,
}

fn split_preserving_lines(body: &str) -> (Vec<ParsedRawLine<'_>>, &'static str, bool) {
    let ends_with_nl = body.ends_with('\n');
    let default_eol = if body.contains("\r\n") {
        "\r\n"
    } else if body.contains('\n') {
        "\n"
    } else if cfg!(windows) {
        "\r\n"
    } else {
        "\n"
    };

    if body.is_empty() {
        return (Vec::new(), default_eol, false);
    }

    let slice = if ends_with_nl {
        &body[..body.len() - 1]
    } else {
        body
    };

    let lines = slice
        .split('\n')
        .map(|segment| {
            if let Some(stripped) = segment.strip_suffix('\r') {
                ParsedRawLine {
                    text: stripped,
                    had_cr: true,
                }
            } else {
                ParsedRawLine {
                    text: segment,
                    had_cr: false,
                }
            }
        })
        .collect();

    (lines, default_eol, ends_with_nl)
}

fn find_managed_block_bounds(
    lines: &[ParsedRawLine<'_>],
) -> Result<Option<(usize, usize)>, AppError> {
    let start_count = lines
        .iter()
        .filter(|l| l.text.trim() == MANAGED_HOSTS_START_MARKER)
        .count();
    let end_count = lines
        .iter()
        .filter(|l| l.text.trim() == MANAGED_HOSTS_END_MARKER)
        .count();

    if start_count > 1 || end_count > 1 {
        return Err(AppError::validation(
            "Found multiple LocOps Managed Hosts marker blocks; refusing to modify hosts file",
        ));
    }

    let start_idx = lines
        .iter()
        .position(|l| l.text.trim() == MANAGED_HOSTS_START_MARKER);
    let Some(start) = start_idx else {
        if end_count > 0 {
            return Err(AppError::validation(
                "Existing LocOps Managed Hosts block is missing its start marker; refusing to modify hosts file",
            ));
        }
        return Ok(None);
    };

    let end_rel = lines[start + 1..]
        .iter()
        .position(|l| l.text.trim() == MANAGED_HOSTS_END_MARKER);
    let Some(rel) = end_rel else {
        return Err(AppError::validation(
            "Existing LocOps Managed Hosts block is missing its end marker; refusing to modify hosts file",
        ));
    };

    Ok(Some((start, start + 1 + rel)))
}

fn parse_hosts_line_tokens(line: &str) -> Option<(IpAddr, Vec<String>)> {
    let active = match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    };
    let mut parts = active.split_whitespace();
    let ip_raw = parts.next()?;
    let ip = ip_raw.parse::<IpAddr>().ok()?;
    let hosts: Vec<String> = parts
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    Some((ip, hosts))
}

fn extract_managed_entries_in_range(lines: &[ParsedRawLine<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        if let Some((_, hosts)) = parse_hosts_line_tokens(line.text) {
            for h in hosts {
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

fn rebuild_hosts_content(
    has_bom: bool,
    chunks: &[String],
    eol: &str,
    trailing_newline: bool,
) -> String {
    let mut out = String::new();
    if has_bom {
        out.push('\u{FEFF}');
    }
    if chunks.is_empty() {
        return out;
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        out.push_str(chunk);
        if idx + 1 < chunks.len() || trailing_newline {
            out.push_str(eol);
        }
    }
    out
}

fn strip_trailing_cr_preserving_chunk(line: ParsedRawLine<'_>, default_eol: &str) -> String {
    // Only preserve explicit `\r` when default_eol itself isn't `\r\n`, or simply keep text + eol uniformly.
    if default_eol == "\r\n" || !line.had_cr {
        line.text.to_string()
    } else {
        format!("{}\r", line.text)
    }
}

/// Inspects the OS `hosts` text and returns normalized hostnames inside the LocOps marker block.
pub fn inspect_managed_hosts_content(content: &str) -> Result<Vec<String>, AppError> {
    let body = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let (lines, _, _) = split_preserving_lines(body);
    let Some((start, end)) = find_managed_block_bounds(&lines)? else {
        return Ok(Vec::new());
    };
    Ok(extract_managed_entries_in_range(&lines[start + 1..end]))
}

/// Plans a non-destructive insertion of `127.0.0.1 <domain>` into the LocOps marker block,
/// preserving every byte outside the block and failing closed on external IP conflicts.
pub fn plan_hosts_upsert(
    content: &str,
    domain: &str,
) -> Result<(Option<String>, HostsMutationStatus, usize), AppError> {
    let normalized_domain = validate_managed_hosts_domain(domain)?;
    let (has_bom, body) = match content.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, content),
    };
    let (lines, default_eol, _) = split_preserving_lines(body);
    let bounds = find_managed_block_bounds(&lines)?;

    let managed_entries = match bounds {
        Some((start, end)) => extract_managed_entries_in_range(&lines[start + 1..end]),
        None => Vec::new(),
    };

    // Check external lines outside the LocOps block so existing user entries are never broken or shadowed.
    for (idx, line) in lines.iter().enumerate() {
        if let Some((start, end)) = bounds {
            if idx >= start && idx <= end {
                continue;
            }
        }
        if let Some((ip, hosts)) = parse_hosts_line_tokens(line.text) {
            if hosts.iter().any(|h| h == &normalized_domain) {
                if ip.is_loopback() {
                    return Ok((
                        None,
                        HostsMutationStatus::AlreadyExistsExternalLoopback,
                        managed_entries.len(),
                    ));
                }
                return Ok((
                    None,
                    HostsMutationStatus::ConflictExternalIp {
                        existing_ip: ip.to_string(),
                        line_number: idx + 1,
                    },
                    managed_entries.len(),
                ));
            }
        }
    }

    if managed_entries.iter().any(|h| h == &normalized_domain) {
        return Ok((
            None,
            HostsMutationStatus::AlreadyManaged,
            managed_entries.len(),
        ));
    }

    let mut next_entries = managed_entries;
    next_entries.push(normalized_domain.clone());

    let mut chunks: Vec<String> = Vec::with_capacity(lines.len() + next_entries.len() + 3);
    match bounds {
        Some((start, end)) => {
            for line in &lines[..start] {
                chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
            }
            chunks.push(MANAGED_HOSTS_START_MARKER.to_string());
            for entry in &next_entries {
                chunks.push(format!("127.0.0.1 {entry}"));
            }
            chunks.push(MANAGED_HOSTS_END_MARKER.to_string());
            for line in &lines[end + 1..] {
                chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
            }
        }
        None => {
            for line in &lines {
                chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
            }
            if let Some(last) = chunks.last() {
                if !last.is_empty() {
                    chunks.push(String::new());
                }
            }
            chunks.push(MANAGED_HOSTS_START_MARKER.to_string());
            for entry in &next_entries {
                chunks.push(format!("127.0.0.1 {entry}"));
            }
            chunks.push(MANAGED_HOSTS_END_MARKER.to_string());
        }
    }

    let new_content = rebuild_hosts_content(has_bom, &chunks, default_eol, true);
    Ok((
        Some(new_content),
        HostsMutationStatus::Added,
        next_entries.len(),
    ))
}

/// Plans removal of `<domain>` strictly from inside the LocOps marker block.
/// Removes the marker block itself when its last entry is deleted, never altering user lines.
pub fn plan_hosts_remove(
    content: &str,
    domain: &str,
) -> Result<(Option<String>, HostsMutationStatus, usize), AppError> {
    let normalized_domain = validate_managed_hosts_domain(domain)?;
    let (has_bom, body) = match content.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, content),
    };
    let (lines, default_eol, ends_with_nl) = split_preserving_lines(body);
    let Some((start, end)) = find_managed_block_bounds(&lines)? else {
        return Ok((None, HostsMutationStatus::NotFound, 0));
    };

    let managed_entries = extract_managed_entries_in_range(&lines[start + 1..end]);
    if !managed_entries.iter().any(|h| h == &normalized_domain) {
        return Ok((None, HostsMutationStatus::NotFound, managed_entries.len()));
    }

    let remaining: Vec<String> = managed_entries
        .into_iter()
        .filter(|h| h != &normalized_domain)
        .collect();

    let mut chunks: Vec<String> = Vec::with_capacity(lines.len());
    for line in &lines[..start] {
        chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
    }

    if remaining.is_empty() {
        // Trim a single blank separator line immediately preceding the block if there are no trailing lines after it.
        if lines[end + 1..].is_empty() && chunks.last().is_some_and(|s| s.is_empty()) {
            chunks.pop();
        }
    } else {
        chunks.push(MANAGED_HOSTS_START_MARKER.to_string());
        for entry in &remaining {
            chunks.push(format!("127.0.0.1 {entry}"));
        }
        chunks.push(MANAGED_HOSTS_END_MARKER.to_string());
    }

    for line in &lines[end + 1..] {
        chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
    }

    let new_content = rebuild_hosts_content(
        has_bom,
        &chunks,
        default_eol,
        ends_with_nl || !remaining.is_empty(),
    );
    Ok((
        Some(new_content),
        HostsMutationStatus::Removed,
        remaining.len(),
    ))
}

/// Removes the entire LocOps Managed Hosts block (preserving every external line and comment).
pub fn plan_hosts_remove_all_managed(content: &str) -> Result<Option<String>, AppError> {
    let (has_bom, body) = match content.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, content),
    };
    let (lines, default_eol, ends_with_nl) = split_preserving_lines(body);
    let Some((start, end)) = find_managed_block_bounds(&lines)? else {
        return Ok(None);
    };

    let mut chunks: Vec<String> = Vec::with_capacity(lines.len());
    for line in &lines[..start] {
        chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
    }
    if lines[end + 1..].is_empty() && chunks.last().is_some_and(|s| s.is_empty()) {
        chunks.pop();
    }
    for line in &lines[end + 1..] {
        chunks.push(strip_trailing_cr_preserving_chunk(*line, default_eol));
    }

    Ok(Some(rebuild_hosts_content(
        has_bom,
        &chunks,
        default_eol,
        ends_with_nl,
    )))
}
