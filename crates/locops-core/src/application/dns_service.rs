//! Application services for DNS diagnostics and Domain Registry management.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use crate::domain::app_error::AppError;
use crate::domain::dns::{
    DnsDiagnosticResult, DnsIssue, DnsIssueKind, DnsQueryStatus, DnsRecord, DnsRecordType,
    DomainKind, DomainRegistryEntry, IssueSeverity,
};
use crate::domain::models::{DomainName, Route};
use crate::ports::dns::{DnsResolverPort, DomainRepositoryPort, HostsFilePort};

/// Standard loopback IPv4 address for local gateway routing.
pub const DEFAULT_LOOPBACK_IPV4: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
/// Standard loopback IPv6 address for local gateway routing.
pub const DEFAULT_LOOPBACK_IPV6: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1);

/// Coordinates domain DNS inspection, system resolution, and hosts file diagnostics.
pub struct DnsDiagnosticService {
    resolver: Arc<dyn DnsResolverPort>,
    hosts_file: Arc<dyn HostsFilePort>,
}

impl DnsDiagnosticService {
    /// Creates a new DnsDiagnosticService.
    #[must_use]
    pub fn new(resolver: Arc<dyn DnsResolverPort>, hosts_file: Arc<dyn HostsFilePort>) -> Self {
        Self {
            resolver,
            hosts_file,
        }
    }

    /// Performs a full diagnostic evaluation on a domain name.
    pub fn diagnose_domain(
        &self,
        domain: &DomainName,
        custom_expected_ip: Option<IpAddr>,
    ) -> Result<DnsDiagnosticResult, AppError> {
        let start = Instant::now();
        let kind = DomainKind::classify(domain);

        // Define expected IP targets: default to 127.0.0.1 and ::1 unless customized
        let expected_ips: Vec<IpAddr> = if let Some(ip) = custom_expected_ip {
            vec![ip]
        } else {
            vec![
                IpAddr::V4(DEFAULT_LOOPBACK_IPV4),
                IpAddr::V6(DEFAULT_LOOPBACK_IPV6),
            ]
        };

        // Step 1: System name resolution (mirrors what curl / browser experiences)
        let system_ips = self.resolver.resolve_system(domain).unwrap_or_default();

        // Step 2: Wire DNS record queries for A, AAAA, and CNAME in parallel
        let (a_records, aaaa_records, cname_records) = std::thread::scope(|s| {
            let h_a = s.spawn(|| self.query_a_records(domain));
            let h_aaaa = s.spawn(|| self.query_aaaa_records(domain));
            let h_cname = s.spawn(|| self.query_cname_records(domain));
            (
                h_a.join().unwrap_or_default(),
                h_aaaa.join().unwrap_or_default(),
                h_cname.join().unwrap_or_default(),
            )
        });

        // Step 3: Inspect local hosts file
        let hosts_inspection = self.hosts_file.inspect_domain(domain).unwrap_or_default();

        // Determine query completion status
        let query_status = if !a_records.is_empty()
            || !aaaa_records.is_empty()
            || !system_ips.is_empty()
            || !cname_records.is_empty()
        {
            DnsQueryStatus::Resolved
        } else {
            DnsQueryStatus::NxDomain
        };

        // Combine all discovered IPs for analysis
        let mut all_resolved_ips: Vec<IpAddr> = Vec::new();
        for ip in &system_ips {
            if !all_resolved_ips.contains(ip) {
                all_resolved_ips.push(*ip);
            }
        }
        for ip in &a_records {
            let addr = IpAddr::V4(*ip);
            if !all_resolved_ips.contains(&addr) {
                all_resolved_ips.push(addr);
            }
        }
        for ip in &aaaa_records {
            let addr = IpAddr::V6(*ip);
            if !all_resolved_ips.contains(&addr) {
                all_resolved_ips.push(addr);
            }
        }

        // Loopback verification: true if at least one IP resolved and all resolved IPs are loopback
        let is_loopback = !all_resolved_ips.is_empty()
            && all_resolved_ips.iter().all(|ip| match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => v6.is_loopback(),
            });

        // Expected target match verification
        let matches_expected_ip = if custom_expected_ip.is_some() {
            all_resolved_ips.iter().any(|ip| expected_ips.contains(ip))
        } else {
            is_loopback
        };

        // Synthesize issues and remediation guidance
        let mut issues: Vec<DnsIssue> = Vec::new();

        match kind {
            DomainKind::Localhost => {
                issues.push(DnsIssue {
                    kind: DnsIssueKind::Rfc6761LoopbackReady,
                    severity: IssueSeverity::Info,
                    message: "Domain follows RFC 6761 special-use localhost rules.".to_string(),
                    remediation_hint: "Standard OS resolvers route *.localhost to loopback automatically without hosts file configuration.".to_string(),
                });
            }
            DomainKind::LocalTld => {
                if hosts_inspection.matching_entries.is_empty() {
                    issues.push(DnsIssue {
                        kind: DnsIssueKind::MissingHostsEntry,
                        severity: IssueSeverity::Warning,
                        message: format!("Domain '{domain}' is a local TLD but is not mapped in your system hosts file."),
                        remediation_hint: format!("Add '127.0.0.1 {}' to {} or use a .localhost domain.", domain, hosts_inspection.path),
                    });
                }
            }
            DomainKind::PublicFqdn => {
                // Check if it resolves to a public non-loopback IP while expecting local loopback
                if custom_expected_ip.is_none() && !all_resolved_ips.is_empty() && !is_loopback {
                    issues.push(DnsIssue {
                        kind: DnsIssueKind::PointsToExternalIp,
                        severity: IssueSeverity::Warning,
                        message: format!("Domain '{domain}' resolves to external non-loopback IP addresses ({:?}).", all_resolved_ips),
                        remediation_hint: "If you want local testing without public DNS propagation, add a loopback mapping to your hosts file.".to_string(),
                    });
                }
            }
        }

        // If domain did not resolve to anything at all
        if all_resolved_ips.is_empty() && cname_records.is_empty() {
            issues.push(DnsIssue {
                kind: DnsIssueKind::NotResolving,
                severity: IssueSeverity::Error,
                message: format!("Domain '{domain}' does not resolve to any IP address."),
                remediation_hint: match kind {
                    DomainKind::Localhost => "Ensure your OS loopback interface is active.".to_string(),
                    DomainKind::LocalTld => format!("Add '127.0.0.1 {}' to your hosts file.", domain),
                    DomainKind::PublicFqdn => "Configure an A/AAAA record at your DNS provider or map it in your hosts file.".to_string(),
                },
            });
        }

        // Hosts file mismatch check
        if !hosts_inspection.matching_entries.is_empty() {
            let hosts_has_expected = hosts_inspection.matching_entries.iter().any(|entry| {
                expected_ips.contains(&entry.ip)
                    || (custom_expected_ip.is_none() && entry.ip.is_loopback())
            });

            if !hosts_has_expected {
                issues.push(DnsIssue {
                    kind: DnsIssueKind::HostsFileMismatch,
                    severity: IssueSeverity::Warning,
                    message: format!("Hosts file has entries for '{domain}' but none point to expected target ({:?}).", expected_ips),
                    remediation_hint: format!("Update {} so that '{}' points to 127.0.0.1.", hosts_inspection.path, domain),
                });
            }
        }

        // CNAME chain detection
        if cname_records.len() > 1 {
            issues.push(DnsIssue {
                kind: DnsIssueKind::CnameChain,
                severity: IssueSeverity::Info,
                message: format!(
                    "Domain has a CNAME alias chain: {}",
                    cname_records.join(" -> ")
                ),
                remediation_hint: "CNAME resolution is working as expected.".to_string(),
            });
        }

        let latency_ms = start.elapsed().as_millis() as u64;
        let checked_at_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(DnsDiagnosticResult {
            domain: domain.clone(),
            kind,
            query_status,
            a_records,
            aaaa_records,
            cname_records,
            is_loopback,
            matches_expected_ip,
            expected_ips,
            hosts_file: hosts_inspection,
            issues,
            latency_ms,
            checked_at_epoch_s,
            endpoint_probe: None,
        })
    }

    fn query_a_records(&self, domain: &DomainName) -> Vec<Ipv4Addr> {
        match self.resolver.query_records(domain, DnsRecordType::A) {
            Ok(records) => records
                .into_iter()
                .filter_map(|r| match r {
                    DnsRecord::A { ip, .. } => Some(ip),
                    _ => None,
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn query_aaaa_records(&self, domain: &DomainName) -> Vec<Ipv6Addr> {
        match self.resolver.query_records(domain, DnsRecordType::Aaaa) {
            Ok(records) => records
                .into_iter()
                .filter_map(|r| match r {
                    DnsRecord::Aaaa { ip, .. } => Some(ip),
                    _ => None,
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn query_cname_records(&self, domain: &DomainName) -> Vec<String> {
        match self.resolver.query_records(domain, DnsRecordType::Cname) {
            Ok(records) => records
                .into_iter()
                .filter_map(|r| match r {
                    DnsRecord::Cname { target, .. } => Some(target),
                    _ => None,
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Manages domain identity inventory, persistence, and route synchronization.
pub struct DomainRegistryService {
    repo: Arc<dyn DomainRepositoryPort>,
    diagnostic_service: Arc<DnsDiagnosticService>,
}

impl DomainRegistryService {
    /// Creates a new DomainRegistryService.
    #[must_use]
    pub fn new(
        repo: Arc<dyn DomainRepositoryPort>,
        diagnostic_service: Arc<DnsDiagnosticService>,
    ) -> Self {
        Self {
            repo,
            diagnostic_service,
        }
    }

    /// Registers a new domain in the registry.
    pub fn register(
        &self,
        domain: DomainName,
        expected_ip: Option<IpAddr>,
        notes: Option<String>,
    ) -> Result<DomainRegistryEntry, AppError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let entry = DomainRegistryEntry::new(domain, expected_ip, None, None, notes, now);
        self.repo.save(&entry)?;
        Ok(entry)
    }

    /// Lists all domains currently stored in the registry.
    pub fn list_all(&self) -> Result<Vec<DomainRegistryEntry>, AppError> {
        self.repo.list_all()
    }

    /// Deletes a domain from the registry.
    pub fn delete(&self, domain: &DomainName) -> Result<bool, AppError> {
        self.repo.delete(domain)
    }

    /// Runs diagnostics for a domain and persists the result.
    pub fn diagnose_and_update(
        &self,
        domain: &DomainName,
        custom_expected_ip: Option<IpAddr>,
    ) -> Result<DnsDiagnosticResult, AppError> {
        let result = self
            .diagnostic_service
            .diagnose_domain(domain, custom_expected_ip)?;

        // If domain is in registry, update its cached diagnostic
        if let Ok(Some(_)) = self.repo.get_by_domain(domain) {
            let _ = self.repo.update_diagnostic(domain, &result);
        }

        Ok(result)
    }

    /// Batch diagnoses all registered domains.
    pub fn diagnose_all(&self) -> Result<Vec<DnsDiagnosticResult>, AppError> {
        let entries = self.repo.list_all()?;
        let mut results = Vec::with_capacity(entries.len());

        for entry in entries {
            let res = self.diagnose_and_update(&entry.domain, entry.expected_ip)?;
            results.push(res);
        }

        Ok(results)
    }

    /// Synchronizes the domain registry with configured routes in storage.
    pub fn sync_with_routes(&self, routes: &[Route]) -> Result<usize, AppError> {
        let existing = self.repo.list_all()?;
        let existing_set: HashSet<String> = existing
            .into_iter()
            .map(|e| e.domain.as_str().to_string())
            .collect();

        let mut added = 0;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        for route in routes {
            if !existing_set.contains(route.domain.as_str()) {
                let entry = DomainRegistryEntry {
                    domain: route.domain.clone(),
                    kind: DomainKind::classify(&route.domain),
                    expected_ip: Some(IpAddr::V4(DEFAULT_LOOPBACK_IPV4)),
                    assigned_route_id: Some(route.id),
                    assigned_project_id: Some(route.project_id),
                    notes: Some(format!("Auto-synchronized from route '{}'", route.domain)),
                    created_at_epoch_s: now,
                    last_diagnostic: None,
                };
                self.repo.save(&entry)?;
                added += 1;
            }
        }

        Ok(added)
    }
}
