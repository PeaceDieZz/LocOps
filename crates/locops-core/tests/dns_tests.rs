use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use locops_core::application::dns_service::{DnsDiagnosticService, DomainRegistryService};
use locops_core::application::in_memory::{
    InMemoryDomainRepository, MockDnsResolver, MockHostsFileReader,
};
use locops_core::domain::dns::{
    inspect_managed_hosts_content, plan_hosts_remove, plan_hosts_remove_all_managed,
    plan_hosts_upsert, validate_managed_hosts_domain, DnsIssueKind, DnsQueryStatus, DnsRecord,
    DnsRecordType, DomainKind, HostsMutationStatus, IssueSeverity, MANAGED_HOSTS_END_MARKER,
    MANAGED_HOSTS_START_MARKER,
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

#[test]
fn test_validate_managed_hosts_domain_allowlists_local_tlds_only() {
    assert_eq!(
        validate_managed_hosts_domain("app.local").unwrap(),
        "app.local"
    );
    assert_eq!(
        validate_managed_hosts_domain("My-App.TEST").unwrap(),
        "my-app.test"
    );
    assert_eq!(
        validate_managed_hosts_domain("svc.internal").unwrap(),
        "svc.internal"
    );
    assert_eq!(
        validate_managed_hosts_domain("nas.lan").unwrap(),
        "nas.lan"
    );
    assert_eq!(
        validate_managed_hosts_domain("router.home.arpa").unwrap(),
        "router.home.arpa"
    );

    assert!(validate_managed_hosts_domain("localhost").is_err());
    assert!(validate_managed_hosts_domain("app.localhost").is_err());
    assert!(validate_managed_hosts_domain("example.com").is_err());
    assert!(validate_managed_hosts_domain(".local").is_err());
    assert!(validate_managed_hosts_domain("127.0.0.1").is_err());
    assert!(validate_managed_hosts_domain("evil.local\n1.2.3.4 bank.com").is_err());
    assert!(validate_managed_hosts_domain("app.local #comment").is_err());
}

#[test]
fn test_plan_hosts_upsert_remove_and_cleanup_preserve_external_content() {
    let original = "\u{FEFF}# Copyright Microsoft\r\n127.0.0.1 custom.local\r\n10.0.0.5 external.test # lab host\r\n";

    // 1. External loopback already exists -> no-op
    let (diff_ext, st_ext, cnt_ext) = plan_hosts_upsert(original, "custom.local").unwrap();
    assert!(diff_ext.is_none());
    assert_eq!(st_ext, HostsMutationStatus::AlreadyExistsExternalLoopback);
    assert_eq!(cnt_ext, 0);

    // 2. External non-loopback conflict -> refused without touching file
    let (diff_conf, st_conf, _) = plan_hosts_upsert(original, "external.test").unwrap();
    assert!(diff_conf.is_none());
    assert_eq!(
        st_conf,
        HostsMutationStatus::ConflictExternalIp {
            existing_ip: "10.0.0.5".to_string(),
            line_number: 3
        }
    );

    // 3. Upsert two managed domains
    let (after_first, st1, cnt1) = plan_hosts_upsert(original, "api.local").unwrap();
    assert_eq!(st1, HostsMutationStatus::Added);
    assert_eq!(cnt1, 1);
    let content1 = after_first.unwrap();
    assert!(content1.starts_with("\u{FEFF}# Copyright Microsoft\r\n127.0.0.1 custom.local\r\n10.0.0.5 external.test # lab host\r\n"));
    assert!(content1.contains(MANAGED_HOSTS_START_MARKER));
    assert!(content1.contains("127.0.0.1 api.local\r\n"));
    assert!(content1.contains(MANAGED_HOSTS_END_MARKER));

    let (dup, st_dup, _) = plan_hosts_upsert(&content1, "api.local").unwrap();
    assert!(dup.is_none());
    assert_eq!(st_dup, HostsMutationStatus::AlreadyManaged);

    let (after_second, st2, cnt2) = plan_hosts_upsert(&content1, "web.test").unwrap();
    assert_eq!(st2, HostsMutationStatus::Added);
    assert_eq!(cnt2, 2);
    let content2 = after_second.unwrap();
    assert_eq!(
        inspect_managed_hosts_content(&content2).unwrap(),
        vec!["api.local", "web.test"]
    );

    // 4. Removing first entry preserves second entry and external lines
    let (after_rem1, st_rem1, cnt_rem1) = plan_hosts_remove(&content2, "api.local").unwrap();
    assert_eq!(st_rem1, HostsMutationStatus::Removed);
    assert_eq!(cnt_rem1, 1);
    let content3 = after_rem1.unwrap();
    assert!(!content3.contains("api.local"));
    assert!(content3.contains("127.0.0.1 web.test"));
    assert!(content3.contains("10.0.0.5 external.test # lab host"));

    // 5. Removing last entry deletes marker block cleanly and leaves external content intact
    let (after_rem2, st_rem2, cnt_rem2) = plan_hosts_remove(&content3, "web.test").unwrap();
    assert_eq!(st_rem2, HostsMutationStatus::Removed);
    assert_eq!(cnt_rem2, 0);
    let content4 = after_rem2.unwrap();
    assert!(!content4.contains(MANAGED_HOSTS_START_MARKER));
    assert!(!content4.contains(MANAGED_HOSTS_END_MARKER));
    assert_eq!(content4, original);

    // 6. Full cleanup strips the managed block cleanly
    let cleaned = plan_hosts_remove_all_managed(&content2).unwrap().unwrap();
    assert_eq!(cleaned, original);
}
