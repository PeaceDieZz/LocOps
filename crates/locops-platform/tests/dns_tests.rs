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
