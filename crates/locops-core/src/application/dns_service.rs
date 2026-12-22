//! Application services for DNS diagnostics and Domain Registry management.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use crate::domain::app_error::AppError;
use crate::domain::dns::{
    is_vpn_fake_ip, DnsDiagnosticResult, DnsIssue, DnsIssueKind, DnsQueryStatus, DnsRecord,
    DnsRecordType, DomainKind, DomainRegistryEntry, IssueSeverity,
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

        // Define expected IP targets:
        // - explicit custom IP if supplied;
        // - local/loopback domains default to 127.0.0.1 / ::1;
        // - public FQDNs resolve via public DNS unless overridden explicitly.
        let expected_ips: Vec<IpAddr> = if let Some(ip) = custom_expected_ip {
            vec![ip]
        } else if kind == DomainKind::PublicFqdn {
            Vec::new()
        } else {
            vec![
                IpAddr::V4(DEFAULT_LOOPBACK_IPV4),
                IpAddr::V6(DEFAULT_LOOPBACK_IPV6),
            ]
        };

        // Step 1: System name resolution (mirrors what curl / browser experiences)
        let system_ips = self.resolver.resolve_system(domain).unwrap_or_default();

        // Step 2: Wire DNS record queries for A, AAAA, and CNAME in parallel
        let (mut a_records, mut aaaa_records, mut cname_records) = std::thread::scope(|s| {
            let h_a = s.spawn(|| self.query_a_records(domain));
            let h_aaaa = s.spawn(|| self.query_aaaa_records(domain));
            let h_cname = s.spawn(|| self.query_cname_records(domain));
            (
                h_a.join().unwrap_or_default(),
                h_aaaa.join().unwrap_or_default(),
                h_cname.join().unwrap_or_default(),
            )
        });

        let udp_has_fake_ip = a_records.iter().any(|ip| is_vpn_fake_ip(IpAddr::V4(*ip)));
        let udp_empty = a_records.is_empty() && aaaa_records.is_empty() && cname_records.is_empty();
        let mut public_dns_via_doh = false;

        // Step 2b: For PublicFqdn, fall back to encrypted DoH when UDP/53 is intercepted by a VPN
        // TUN Fake-IP (`198.18.0.0/15`) or fails/returns empty.
        if kind == DomainKind::PublicFqdn && (udp_has_fake_ip || udp_empty) {
            let (doh_a_raw, doh_aaaa, doh_cname) = std::thread::scope(|s| {
                let h_a = s.spawn(|| self.query_doh_a_records(domain));
                let h_aaaa = s.spawn(|| self.query_doh_aaaa_records(domain));
                let h_cname = s.spawn(|| self.query_doh_cname_records(domain));
                (
                    h_a.join().unwrap_or_default(),
                    h_aaaa.join().unwrap_or_default(),
                    h_cname.join().unwrap_or_default(),
                )
            });
            let doh_a: Vec<Ipv4Addr> = doh_a_raw
                .into_iter()
                .filter(|ip| !is_vpn_fake_ip(IpAddr::V4(*ip)))
                .collect();
            if !doh_a.is_empty() || !doh_aaaa.is_empty() || !doh_cname.is_empty() {
                a_records = doh_a;
                aaaa_records = doh_aaaa;
                cname_records = doh_cname;
                public_dns_via_doh = true;
            }
        }

        let system_has_fake_ip = system_ips.iter().any(|ip| is_vpn_fake_ip(*ip)) || udp_has_fake_ip;
        if udp_has_fake_ip && !public_dns_via_doh {
            // Do not surface synthetic TUN Fake-IPs as authoritative public A records
            a_records.retain(|ip| !is_vpn_fake_ip(IpAddr::V4(*ip)));
        }

        // Step 3: Inspect local hosts file
        let hosts_inspection = self.hosts_file.inspect_domain(domain).unwrap_or_default();

        // Combine all real (non-Fake-IP) discovered IPs for analysis
        let mut real_resolved_ips: Vec<IpAddr> = Vec::new();
        for ip in &system_ips {
            if !is_vpn_fake_ip(*ip) && !real_resolved_ips.contains(ip) {
                real_resolved_ips.push(*ip);
            }
        }
        for ip in &a_records {
            let addr = IpAddr::V4(*ip);
            if !is_vpn_fake_ip(addr) && !real_resolved_ips.contains(&addr) {
                real_resolved_ips.push(addr);
            }
        }
        for ip in &aaaa_records {
            let addr = IpAddr::V6(*ip);
            if !real_resolved_ips.contains(&addr) {
                real_resolved_ips.push(addr);
            }
        }

        // Determine query completion status
        let query_status =
            if !real_resolved_ips.is_empty() || !system_ips.is_empty() || !cname_records.is_empty()
            {
                DnsQueryStatus::Resolved
            } else {
                DnsQueryStatus::NxDomain
            };

        // Loopback verification: true if at least one real IP resolved and all real IPs are loopback
        let is_loopback = !real_resolved_ips.is_empty()
            && real_resolved_ips.iter().all(|ip| match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => v6.is_loopback(),
            });
        let has_real_public_ip = !real_resolved_ips.is_empty()
            && real_resolved_ips.iter().any(|ip| match ip {
                IpAddr::V4(v4) => !v4.is_loopback() && !is_vpn_fake_ip(IpAddr::V4(*v4)),
                IpAddr::V6(v6) => !v6.is_loopback(),
            });

        // Expected target match verification
        let matches_expected_ip = if custom_expected_ip.is_some() {
            real_resolved_ips.iter().any(|ip| expected_ips.contains(ip))
        } else if kind == DomainKind::PublicFqdn {
            has_real_public_ip || is_loopback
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
                // Only warn about external IP when caller explicitly expected a custom IP
                if custom_expected_ip.is_some()
                    && !real_resolved_ips.is_empty()
                    && !matches_expected_ip
                {
                    issues.push(DnsIssue {
                        kind: DnsIssueKind::PointsToExternalIp,
                        severity: IssueSeverity::Warning,
                        message: format!(
                            "Domain '{domain}' resolves to ({:?}) instead of expected ({:?}).",
                            real_resolved_ips, expected_ips
                        ),
                        remediation_hint: "Verify your DNS record or hosts file mapping."
                            .to_string(),
                    });
                }

                if system_has_fake_ip {
                    let fake_list: Vec<String> = system_ips
                        .iter()
                        .filter(|ip| is_vpn_fake_ip(**ip))
                        .map(ToString::to_string)
                        .collect();
                    if has_real_public_ip {
                        issues.push(DnsIssue {
                            kind: DnsIssueKind::VpnFakeIpDetected,
                            severity: IssueSeverity::Info,
                            message: format!(
                                "OS resolver returned VPN TUN Fake-IP ({}); real public DNS records were resolved via HTTPS (DoH).",
                                fake_list.join(", ")
                            ),
                            remediation_hint: "Traffic through your local Gateway works, though local browsers see the TUN Fake-IP unless excluded in your VPN client.".to_string(),
                        });
                    } else if !is_loopback {
                        issues.push(DnsIssue {
                            kind: DnsIssueKind::VpnFakeIpDetected,
                            severity: IssueSeverity::Warning,
                            message: format!(
                                "OS resolver returned VPN TUN Fake-IP ({}) and public DoH lookup could not confirm external records.",
                                fake_list.join(", ")
                            ),
                            remediation_hint: "Add the domain to your VPN TUN fake-ip-filter or temporarily pause TUN mode to verify public DNS.".to_string(),
                        });
                    }
                }
            }
        }

        // If domain did not resolve to anything real at all
        if real_resolved_ips.is_empty() && cname_records.is_empty() && !system_has_fake_ip {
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
                if let Some(custom_ip) = custom_expected_ip {
                    entry.ip == custom_ip
                } else if kind == DomainKind::PublicFqdn {
                    entry.ip.is_loopback() || real_resolved_ips.contains(&entry.ip)
                } else {
                    entry.ip.is_loopback()
                }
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
            system_ips,
            a_records,
            aaaa_records,
            cname_records,
            public_dns_via_doh,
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

    fn query_doh_a_records(&self, domain: &DomainName) -> Vec<Ipv4Addr> {
        match self.resolver.query_records_doh(domain, DnsRecordType::A) {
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

    fn query_doh_aaaa_records(&self, domain: &DomainName) -> Vec<Ipv6Addr> {
        match self.resolver.query_records_doh(domain, DnsRecordType::Aaaa) {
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

    fn query_doh_cname_records(&self, domain: &DomainName) -> Vec<String> {
        match self
            .resolver
            .query_records_doh(domain, DnsRecordType::Cname)
        {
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
                    expected_ip: None,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::dns::HostsFileInspection;

    struct MockDnsResolver {
        system: Vec<IpAddr>,
        udp_a: Vec<DnsRecord>,
        doh_a: Vec<DnsRecord>,
        doh_aaaa: Vec<DnsRecord>,
        doh_cname: Vec<DnsRecord>,
    }

    impl DnsResolverPort for MockDnsResolver {
        fn query_records(
            &self,
            _domain: &DomainName,
            record_type: DnsRecordType,
        ) -> Result<Vec<DnsRecord>, AppError> {
            Ok(match record_type {
                DnsRecordType::A => self.udp_a.clone(),
                DnsRecordType::Aaaa | DnsRecordType::Cname => Vec::new(),
            })
        }

        fn query_records_doh(
            &self,
            _domain: &DomainName,
            record_type: DnsRecordType,
        ) -> Result<Vec<DnsRecord>, AppError> {
            Ok(match record_type {
                DnsRecordType::A => self.doh_a.clone(),
                DnsRecordType::Aaaa => self.doh_aaaa.clone(),
                DnsRecordType::Cname => self.doh_cname.clone(),
            })
        }

        fn resolve_system(&self, _domain: &DomainName) -> Result<Vec<IpAddr>, AppError> {
            Ok(self.system.clone())
        }
    }

    struct EmptyHosts;

    impl HostsFilePort for EmptyHosts {
        fn hosts_file_path(&self) -> &std::path::Path {
            std::path::Path::new("C:\\Windows\\System32\\drivers\\etc\\hosts")
        }

        fn read_all_entries(&self) -> Result<Vec<crate::domain::dns::HostsFileEntry>, AppError> {
            Ok(Vec::new())
        }

        fn inspect_domain(&self, _domain: &DomainName) -> Result<HostsFileInspection, AppError> {
            Ok(HostsFileInspection {
                path: self.hosts_file_path().to_string_lossy().to_string(),
                exists: true,
                total_entries: 0,
                matching_entries: Vec::new(),
            })
        }
    }

    #[test]
    fn test_is_vpn_fake_ip_range() {
        assert!(is_vpn_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(is_vpn_fake_ip("198.18.1.159".parse().unwrap()));
        assert!(is_vpn_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_vpn_fake_ip("198.17.255.255".parse().unwrap()));
        assert!(!is_vpn_fake_ip("198.20.0.1".parse().unwrap()));
        assert!(!is_vpn_fake_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_vpn_fake_ip("95.27.15.120".parse().unwrap()));
        assert!(!is_vpn_fake_ip("::1".parse().unwrap()));
    }

    #[test]
    fn test_public_fqdn_resolving_to_public_ip_is_healthy_without_hosts_warning() {
        let public_ip: Ipv4Addr = "95.27.15.120".parse().unwrap();
        let resolver = Arc::new(MockDnsResolver {
            system: vec![IpAddr::V4(public_ip)],
            udp_a: vec![DnsRecord::A {
                ip: public_ip,
                ttl_s: Some(300),
            }],
            doh_a: Vec::new(),
            doh_aaaa: Vec::new(),
            doh_cname: Vec::new(),
        });
        let svc = DnsDiagnosticService::new(resolver, Arc::new(EmptyHosts));
        let domain = DomainName::parse("borg.webdevs.fun").unwrap();

        let res = svc.diagnose_domain(&domain, None).expect("diagnose");
        assert_eq!(res.kind, DomainKind::PublicFqdn);
        assert!(res.is_healthy());
        assert!(res.matches_expected_ip);
        assert!(res.expected_ips.is_empty());
        assert!(!res.public_dns_via_doh);
        assert!(res.issues.is_empty());
    }

    #[test]
    fn test_public_fqdn_fake_ip_uses_doh_fallback_and_emits_info_only() {
        let fake_ip: Ipv4Addr = "198.18.1.159".parse().unwrap();
        let real_ip: Ipv4Addr = "95.27.15.120".parse().unwrap();
        let resolver = Arc::new(MockDnsResolver {
            system: vec![IpAddr::V4(fake_ip)],
            udp_a: vec![DnsRecord::A {
                ip: fake_ip,
                ttl_s: Some(1),
            }],
            doh_a: vec![DnsRecord::A {
                ip: real_ip,
                ttl_s: Some(300),
            }],
            doh_aaaa: Vec::new(),
            doh_cname: Vec::new(),
        });
        let svc = DnsDiagnosticService::new(resolver, Arc::new(EmptyHosts));
        let domain = DomainName::parse("borg.webdevs.fun").unwrap();

        let res = svc.diagnose_domain(&domain, None).expect("diagnose");
        assert!(res.public_dns_via_doh);
        assert_eq!(res.a_records, vec![real_ip]);
        assert_eq!(res.system_ips, vec![IpAddr::V4(fake_ip)]);
        assert!(res.matches_expected_ip);
        assert!(res.is_healthy());
        assert!(!res
            .issues
            .iter()
            .any(|i| i.severity >= IssueSeverity::Warning));
        assert!(res.issues.iter().any(
            |i| i.kind == DnsIssueKind::VpnFakeIpDetected && i.severity == IssueSeverity::Info
        ));
    }

    #[test]
    fn test_public_fqdn_fake_ip_without_doh_emits_warning_and_hides_fake_a_record() {
        let fake_ip: Ipv4Addr = "198.18.1.159".parse().unwrap();
        let resolver = Arc::new(MockDnsResolver {
            system: vec![IpAddr::V4(fake_ip)],
            udp_a: vec![DnsRecord::A {
                ip: fake_ip,
                ttl_s: Some(1),
            }],
            doh_a: Vec::new(),
            doh_aaaa: Vec::new(),
            doh_cname: Vec::new(),
        });
        let svc = DnsDiagnosticService::new(resolver, Arc::new(EmptyHosts));
        let domain = DomainName::parse("borg.webdevs.fun").unwrap();

        let res = svc.diagnose_domain(&domain, None).expect("diagnose");
        assert!(!res.public_dns_via_doh);
        assert!(res.a_records.is_empty());
        assert!(res
            .issues
            .iter()
            .any(|i| i.kind == DnsIssueKind::VpnFakeIpDetected
                && i.severity == IssueSeverity::Warning));
    }

    #[test]
    fn test_public_fqdn_with_custom_expected_ip_mismatch_warns() {
        let real_ip: Ipv4Addr = "95.27.15.120".parse().unwrap();
        let expected: IpAddr = "203.0.113.10".parse().unwrap();
        let resolver = Arc::new(MockDnsResolver {
            system: vec![IpAddr::V4(real_ip)],
            udp_a: vec![DnsRecord::A {
                ip: real_ip,
                ttl_s: Some(300),
            }],
            doh_a: Vec::new(),
            doh_aaaa: Vec::new(),
            doh_cname: Vec::new(),
        });
        let svc = DnsDiagnosticService::new(resolver, Arc::new(EmptyHosts));
        let domain = DomainName::parse("borg.webdevs.fun").unwrap();

        let res = svc
            .diagnose_domain(&domain, Some(expected))
            .expect("diagnose");
        assert!(!res.matches_expected_ip);
        assert!(res
            .issues
            .iter()
            .any(|i| i.kind == DnsIssueKind::PointsToExternalIp
                && i.severity == IssueSeverity::Warning));
    }
}
