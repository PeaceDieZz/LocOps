use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};

use locops_core::domain::dns::{DnsQueryStatus, DnsRecord, DnsRecordType};
use locops_core::domain::models::DomainName;
use locops_core::ports::{DnsResolverPort, HostsFilePort};
use locops_platform::dns::{
    build_dns_query, encode_qname, parse_dns_response, parse_name, NativeDnsResolver,
    NativeHostsFileReader,
};
use tempfile::tempdir;

#[test]
fn test_hosts_file_parsing_and_inspection() {
    let dir = tempdir().expect("create tempdir");
    let hosts_path = dir.path().join("hosts");

    let sample_hosts_content = r#"
# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.

127.0.0.1       localhost
::1             localhost
127.0.0.1       dev.test   api.test  # inline comment
0.0.0.0         telemetry.tracking.invalid

# Malformed line with bad IP
not-an-ip        bad.host

192.168.1.50    printer.local
"#;

    {
        let mut file = File::create(&hosts_path).expect("create hosts file");
        file.write_all(sample_hosts_content.as_bytes())
            .expect("write hosts file");
    }

    let reader = NativeHostsFileReader::with_path(hosts_path);

    let entries = reader.read_all_entries().expect("read entries");
    assert!(entries
        .iter()
        .any(|e| e.hostname == "localhost" && e.ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(entries
        .iter()
        .any(|e| e.hostname == "localhost" && e.ip == "::1".parse::<IpAddr>().unwrap()));
    assert!(entries.iter().any(|e| e.hostname == "dev.test"));
    assert!(entries.iter().any(|e| e.hostname == "api.test"));
    assert!(entries.iter().any(|e| e.hostname == "printer.local"));
    // "bad.host" should be skipped gracefully
    assert!(!entries.iter().any(|e| e.hostname == "bad.host"));

    // Inspect domain matching
    let dev_domain = DomainName::parse("dev.test").unwrap();
    let inspection = reader
        .inspect_domain(&dev_domain)
        .expect("inspect dev.test");
    assert!(inspection.exists);
    assert_eq!(inspection.matching_entries.len(), 1);
    assert_eq!(
        inspection.matching_entries[0].ip,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    );

    // Inspect domain non-matching
    let absent_domain = DomainName::parse("nonexistent.test").unwrap();
    let abs_insp = reader
        .inspect_domain(&absent_domain)
        .expect("inspect nonexistent");
    assert!(abs_insp.exists);
    assert_eq!(abs_insp.matching_entries.len(), 0);
}

#[test]
fn test_wire_dns_encoding_and_query_builder() {
    let qname = encode_qname("app.test").expect("encode qname");
    assert_eq!(qname, b"\x03app\x04test\x00");

    let query_a =
        build_dns_query(0x1234, "api.localhost", DnsRecordType::A).expect("build query A");
    assert_eq!(query_a.len(), 12 + 15 + 4); // 12 header + api.localhost (1+3+1+9+1) + 4 type/class
    assert_eq!(&query_a[0..2], &[0x12, 0x34]); // Tx ID
    assert_eq!(&query_a[2..4], &[0x01, 0x00]); // Recursion desired flag
    assert_eq!(&query_a[4..6], &[0x00, 0x01]); // 1 question

    // Name parsing
    let (name, consumed) = parse_name(&query_a, 12).expect("parse name");
    assert_eq!(name, "api.localhost");
    assert_eq!(consumed, 15);
}

#[test]
fn test_wire_dns_response_parsing() {
    // Construct synthetic response for app.test -> 127.0.0.1
    let mut response = Vec::new();

    // 1. Header (12 bytes)
    response.extend_from_slice(&0x4242u16.to_be_bytes()); // ID = 0x4242
    response.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
    response.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    response.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
    response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

    // 2. Question: app.test, A, IN
    response.extend_from_slice(b"\x03app\x04test\x00");
    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN

    // 3. Answer: compression pointer to Question name (0xC00C), A, IN, TTL=300, RDLENGTH=4, 127.0.0.1
    response.extend_from_slice(&[0xC0, 0x0C]); // Pointer to offset 12
    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE A (1), CLASS IN (1)
    response.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300
    response.extend_from_slice(&[0x00, 0x04]); // RDLENGTH = 4
    response.extend_from_slice(&[127, 0, 0, 1]); // 127.0.0.1

    let outcome = parse_dns_response(&response, 0x4242, DnsRecordType::A).expect("parse response");
    assert_eq!(outcome.status, DnsQueryStatus::Resolved);
    assert_eq!(outcome.records.len(), 1);
    match &outcome.records[0] {
        DnsRecord::A { ip, ttl_s } => {
            assert_eq!(*ip, Ipv4Addr::new(127, 0, 0, 1));
            assert_eq!(*ttl_s, Some(300));
        }
        other => panic!("expected A record, got {other:?}"),
    }
}

#[test]
fn test_native_dns_resolver_system_resolution() {
    let resolver = NativeDnsResolver::new();
    let localhost = DomainName::parse("localhost").unwrap();
    let ips = resolver
        .resolve_system(&localhost)
        .expect("resolve localhost");

    // Standard systems will resolve localhost to 127.0.0.1 or ::1
    assert!(
        !ips.is_empty(),
        "localhost should resolve to at least one loopback IP"
    );
    assert!(
        ips.iter().all(|ip| ip.is_loopback()),
        "all localhost IPs should be loopback"
    );
}

#[test]
fn test_managed_hosts_manager_upsert_conflicts_crlf_and_remove() {
    use locops_core::domain::dns::{
        HostsMutationStatus, MANAGED_HOSTS_END_MARKER, MANAGED_HOSTS_START_MARKER,
    };
    use locops_platform::dns::ManagedHostsManager;

    let dir = tempdir().expect("create tempdir");
    let hosts_path = dir.path().join("hosts");
    let initial =
        "# User header\r\n127.0.0.1 existing-loopback.local\r\n192.168.1.44 nas.lan # Keep me\r\n";
    std::fs::write(&hosts_path, initial).expect("seed hosts");

    let manager = ManagedHostsManager::with_path(hosts_path.clone());
    let reader = NativeHostsFileReader::with_path(hosts_path.clone());

    // 1. External loopback is treated as no-op without writing
    let loop_res = manager
        .upsert_entry("existing-loopback.local")
        .expect("external loopback no-op");
    assert_eq!(
        loop_res.status,
        HostsMutationStatus::AlreadyExistsExternalLoopback
    );
    assert_eq!(loop_res.managed_count, 0);

    // 2. External non-loopback fails closed with ConflictExternalIp
    let conflict_res = manager.upsert_entry("nas.lan").expect("conflict report");
    assert_eq!(
        conflict_res.status,
        HostsMutationStatus::ConflictExternalIp {
            existing_ip: "192.168.1.44".to_string(),
            line_number: 3,
        }
    );

    // 3. Upsert allowed local TLD writes isolated marker block & preserves CRLF/comments
    let add1 = manager.upsert_entry("app.test").expect("upsert app.test");
    assert_eq!(add1.status, HostsMutationStatus::Added);
    assert_eq!(add1.managed_count, 1);

    let add_dup = manager.upsert_entry("app.test").expect("idempotent upsert");
    assert_eq!(add_dup.status, HostsMutationStatus::AlreadyManaged);
    assert_eq!(add_dup.managed_count, 1);

    let add2 = manager
        .upsert_entry("api.internal")
        .expect("upsert api.internal");
    assert_eq!(add2.status, HostsMutationStatus::Added);
    assert_eq!(add2.managed_count, 2);

    let content_after_add = std::fs::read_to_string(&hosts_path).expect("read after add");
    assert!(content_after_add.contains(
        "# User header\r\n127.0.0.1 existing-loopback.local\r\n192.168.1.44 nas.lan # Keep me\r\n"
    ));
    assert!(content_after_add.contains(MANAGED_HOSTS_START_MARKER));
    assert!(content_after_add.contains(MANAGED_HOSTS_END_MARKER));

    // Reader marks managed vs external entries accurately
    let all_entries = reader.read_all_entries().expect("read entries");
    let app_entry = all_entries
        .iter()
        .find(|e| e.hostname == "app.test")
        .unwrap();
    assert!(app_entry.is_locops_managed);
    let nas_entry = all_entries
        .iter()
        .find(|e| e.hostname == "nas.lan")
        .unwrap();
    assert!(!nas_entry.is_locops_managed);

    // 4. Remove one leaves block intact, remove last removes block cleanly
    let rem1 = manager.remove_entry("app.test").expect("remove app.test");
    assert_eq!(rem1.status, HostsMutationStatus::Removed);
    assert_eq!(rem1.managed_count, 1);

    let rem2 = manager
        .remove_entry("api.internal")
        .expect("remove api.internal");
    assert_eq!(rem2.status, HostsMutationStatus::Removed);
    assert_eq!(rem2.managed_count, 0);

    let content_after_clean = std::fs::read_to_string(&hosts_path).expect("read after clean");
    assert_eq!(content_after_clean, initial);
}

#[test]
fn test_managed_hosts_manager_rejects_public_and_localhost_domains() {
    use locops_platform::dns::ManagedHostsManager;

    let dir = tempdir().expect("create tempdir");
    let manager = ManagedHostsManager::with_path(dir.path().join("hosts"));

    for blocked in [
        "example.com",
        "sub.webdevs.fun",
        "app.localhost",
        "127.0.0.1",
    ] {
        assert!(
            manager.upsert_entry(blocked).is_err(),
            "expected '{blocked}' to be rejected for managed hosts"
        );
    }
}

#[test]
fn test_hosts_reader_handles_utf8_bom_on_first_line() {
    use locops_core::domain::dns::{MANAGED_HOSTS_END_MARKER, MANAGED_HOSTS_START_MARKER};

    let dir = tempdir().expect("create tempdir");
    let hosts_path = dir.path().join("hosts");
    let bom_content = format!(
        "\u{FEFF}{MANAGED_HOSTS_START_MARKER}\n127.0.0.1 bom-managed.test\n{MANAGED_HOSTS_END_MARKER}\n"
    );
    std::fs::write(&hosts_path, bom_content).expect("write bom hosts");

    let reader = NativeHostsFileReader::with_path(hosts_path);
    let entries = reader.read_all_entries().expect("read bom entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].hostname, "bom-managed.test");
    assert!(entries[0].is_locops_managed);
}
