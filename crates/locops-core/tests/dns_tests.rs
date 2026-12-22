use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use locops_core::application::dns_service::{DnsDiagnosticService, DomainRegistryService};
use locops_core::application::in_memory::{
    InMemoryDomainRepository, MockDnsResolver, MockHostsFileReader,
};
use locops_core::domain::dns::{
    DnsIssueKind, DnsQueryStatus, DnsRecord, DnsRecordType, DomainKind, IssueSeverity,
};
use locops_core::domain::models::{
    DomainName, ProjectId, Route, RouteStatus, TlsMode, UpstreamTarget,
};

#[test]
fn test_domain_kind_classification() {
    let localhost = DomainName::parse("app.localhost").unwrap();
    assert_eq!(DomainKind::classify(&localhost), DomainKind::Localhost);

    let pure_localhost = DomainName::parse("localhost").unwrap();
    assert_eq!(DomainKind::classify(&pure_localhost), DomainKind::Localhost);

    let test_domain = DomainName::parse("app.test").unwrap();
    assert_eq!(DomainKind::classify(&test_domain), DomainKind::LocalTld);

    let internal_domain = DomainName::parse("my-svc.internal").unwrap();
    assert_eq!(DomainKind::classify(&internal_domain), DomainKind::LocalTld);

    let local_domain = DomainName::parse("service.local").unwrap();
    assert_eq!(DomainKind::classify(&local_domain), DomainKind::LocalTld);

    let custom_domain = DomainName::parse("example.com").unwrap();
    assert_eq!(DomainKind::classify(&custom_domain), DomainKind::PublicFqdn);
}

#[test]
fn test_dns_diagnostic_rfc6761_localhost() {
    let resolver = Arc::new(MockDnsResolver::new());
    let hosts_reader = Arc::new(MockHostsFileReader::new(PathBuf::from("/etc/hosts")));

    let domain = DomainName::parse("api.localhost").unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    resolver.set_system_ips("api.localhost", vec![loopback]);

    let service = DnsDiagnosticService::new(resolver, hosts_reader);
    let diag = service
        .diagnose_domain(&domain, None)
        .expect("diagnosis should succeed");

    assert_eq!(diag.domain, domain);
    assert_eq!(diag.kind, DomainKind::Localhost);
    assert_eq!(diag.query_status, DnsQueryStatus::Resolved);
    assert!(diag.is_loopback);
    assert!(diag.is_healthy());
    assert!(diag
        .issues
        .iter()
        .any(|i| i.kind == DnsIssueKind::Rfc6761LoopbackReady));
}

#[test]
fn test_dns_diagnostic_private_tld_missing_hosts() {
    let resolver = Arc::new(MockDnsResolver::new());
    let hosts_reader = Arc::new(MockHostsFileReader::new(PathBuf::from("/etc/hosts")));

    let domain = DomainName::parse("myproject.test").unwrap();
    // No system IPs and no hosts entry

    let service = DnsDiagnosticService::new(resolver, hosts_reader);
    let diag = service
        .diagnose_domain(&domain, None)
        .expect("diagnosis should succeed");

    assert_eq!(diag.kind, DomainKind::LocalTld);
    assert_eq!(diag.query_status, DnsQueryStatus::NxDomain);
    assert!(!diag.is_loopback);
    assert!(!diag.is_healthy());
    assert!(diag
        .issues
        .iter()
        .any(|i| i.kind == DnsIssueKind::MissingHostsEntry));
}

#[test]
fn test_dns_diagnostic_private_tld_with_hosts_entry() {
    let resolver = Arc::new(MockDnsResolver::new());
    let hosts_reader = Arc::new(MockHostsFileReader::new(PathBuf::from("/etc/hosts")));

    let domain = DomainName::parse("myproject.test").unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    hosts_reader.add_entry(loopback, "myproject.test");
    resolver.set_system_ips("myproject.test", vec![loopback]);

    let service = DnsDiagnosticService::new(resolver, hosts_reader);
    let diag = service
        .diagnose_domain(&domain, None)
        .expect("diagnosis should succeed");

    assert_eq!(diag.kind, DomainKind::LocalTld);
    assert_eq!(diag.query_status, DnsQueryStatus::Resolved);
    assert!(diag.is_loopback);
    assert!(diag.is_healthy());
    assert_eq!(diag.hosts_file.matching_entries.len(), 1);
}

#[test]
fn test_dns_diagnostic_external_ip_warning() {
    let resolver = Arc::new(MockDnsResolver::new());
    let hosts_reader = Arc::new(MockHostsFileReader::new(PathBuf::from("/etc/hosts")));

    let domain = DomainName::parse("example.com").unwrap();
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let public_ipv4: Ipv4Addr = "93.184.216.34".parse().unwrap();

    resolver.set_system_ips("example.com", vec![public_ip]);
    resolver.set_records(
        "example.com",
        DnsRecordType::A,
        vec![DnsRecord::A {
            ip: public_ipv4,
            ttl_s: Some(300),
        }],
    );

    let service = DnsDiagnosticService::new(resolver, hosts_reader);
    // Without a custom expected IP, a public FQDN resolving to its public IP is healthy
    let healthy_diag = service
        .diagnose_domain(&domain, None)
        .expect("diagnosis should succeed");

    assert_eq!(healthy_diag.kind, DomainKind::PublicFqdn);
    assert_eq!(healthy_diag.query_status, DnsQueryStatus::Resolved);
    assert!(!healthy_diag.is_loopback);
    assert!(healthy_diag.matches_expected_ip);
    assert!(healthy_diag.is_healthy());
    assert!(healthy_diag.issues.is_empty());

    // When a different custom expected IP is supplied, PointsToExternalIp warning is emitted
    let custom_ip: IpAddr = "203.0.113.5".parse().unwrap();
    let mismatch_diag = service
        .diagnose_domain(&domain, Some(custom_ip))
        .expect("diagnosis with custom IP should succeed");
    assert!(!mismatch_diag.matches_expected_ip);
    assert!(mismatch_diag
        .issues
        .iter()
        .any(|i| i.kind == DnsIssueKind::PointsToExternalIp));
    assert!(mismatch_diag
        .issues
        .iter()
        .any(|i| i.severity == IssueSeverity::Warning));
}

#[test]
fn test_domain_registry_service_crud_and_sync() {
    let repo = Arc::new(InMemoryDomainRepository::new());
    let resolver = Arc::new(MockDnsResolver::new());
    let hosts_reader = Arc::new(MockHostsFileReader::new(PathBuf::from("/etc/hosts")));
    let diag_service = Arc::new(DnsDiagnosticService::new(resolver, hosts_reader));

    let registry = DomainRegistryService::new(repo, diag_service);

    let domain_a = DomainName::parse("api.localhost").unwrap();
    let entry = registry
        .register(domain_a.clone(), None, Some("API service".to_string()))
        .expect("register domain should succeed");

    assert_eq!(entry.domain, domain_a);
    assert_eq!(entry.kind, DomainKind::Localhost);
    assert_eq!(entry.notes.as_deref(), Some("API service"));

    // List domains
    let list = registry.list_all().expect("list should succeed");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].domain, domain_a);

    // Sync from routes
    let target = UpstreamTarget::new("127.0.0.1", 3000).unwrap();
    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("frontend.test").unwrap(),
        target,
        TlsMode::InternalCa,
        1000,
    );
    route.status = RouteStatus::Active;

    let synced_count = registry
        .sync_with_routes(std::slice::from_ref(&route))
        .expect("sync should succeed");
    assert_eq!(synced_count, 1);

    let list_after = registry.list_all().expect("list should succeed");
    assert_eq!(list_after.len(), 2);

    // Delete
    let deleted = registry.delete(&domain_a).expect("delete should succeed");
    assert!(deleted);

    let list_final = registry.list_all().expect("list should succeed");
    assert_eq!(list_final.len(), 1);
    assert_eq!(list_final[0].domain.as_str(), "frontend.test");
}
