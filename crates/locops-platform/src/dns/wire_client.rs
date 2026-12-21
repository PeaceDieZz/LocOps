//! Lightweight zero-dependency DNS wire protocol client (RFC 1035 / RFC 3596).
//!
//! Provides minimal, non-blocking UDP queries for A, AAAA, and CNAME records without external crates.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{DnsQueryStatus, DnsRecord, DnsRecordType};

const DNS_HEADER_LEN: usize = 12;
const MAX_PACKET_SIZE: usize = 512;
const MAX_COMPRESSION_HOPS: usize = 20;

/// Default public DNS fallback resolvers used when testing or when local resolver is unavailable.
pub const FALLBACK_RESOLVERS: &[&str] = &[
    "1.1.1.1:53", // Cloudflare
    "8.8.8.8:53", // Google
];

/// Encodes a dot-separated hostname into RFC 1035 wire format (e.g. `\x03foo\x04test\x00`).
pub fn encode_qname(domain: &str) -> Result<Vec<u8>, AppError> {
    let mut buf = Vec::new();
    let trimmed = domain.trim_matches('.');
    if trimmed.is_empty() {
        return Err(AppError::validation("domain name cannot be empty"));
    }

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::validation(format!(
                "invalid DNS label length in '{domain}'"
            )));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0x00);
    Ok(buf)
}

/// Builds an RFC 1035 query packet for a domain and record type.
pub fn build_dns_query(
    tx_id: u16,
    domain: &str,
    record_type: DnsRecordType,
) -> Result<Vec<u8>, AppError> {
    let mut packet = Vec::with_capacity(64);

    // Header: ID (2 bytes)
    packet.extend_from_slice(&tx_id.to_be_bytes());
    // Flags: 0x0100 (standard query, recursion desired)
    packet.extend_from_slice(&[0x01, 0x00]);
    // QDCOUNT = 1
    packet.extend_from_slice(&[0x00, 0x01]);
    // ANCOUNT = 0
    packet.extend_from_slice(&[0x00, 0x00]);
    // NSCOUNT = 0
    packet.extend_from_slice(&[0x00, 0x00]);
    // ARCOUNT = 0
    packet.extend_from_slice(&[0x00, 0x00]);

    // Question: QNAME
    let qname = encode_qname(domain)?;
    packet.extend_from_slice(&qname);

    // QTYPE (2 bytes)
    let qtype: u16 = match record_type {
        DnsRecordType::A => 1,
        DnsRecordType::Aaaa => 28,
        DnsRecordType::Cname => 5,
    };
    packet.extend_from_slice(&qtype.to_be_bytes());

    // QCLASS = IN (0x0001)
    packet.extend_from_slice(&[0x00, 0x01]);

    Ok(packet)
}

/// Parses a domain name from the DNS packet, supporting RFC 1035 label pointer compression.
pub fn parse_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), AppError> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut bytes_consumed = 0;
    let mut hops = 0;

    while offset < packet.len() {
        let len_byte = packet[offset];

        if len_byte == 0 {
            if !jumped {
                bytes_consumed += 1;
            }
            break;
        }

        if (len_byte & 0xC0) == 0xC0 {
            // Pointer (2 bytes)
            if offset + 1 >= packet.len() {
                return Err(AppError::platform("DNS packet truncated in name pointer"));
            }
            let pointer_offset =
                (((len_byte & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                bytes_consumed += 2;
                jumped = true;
            }

            hops += 1;
            if hops > MAX_COMPRESSION_HOPS {
                return Err(AppError::platform("DNS compression pointer loop detected"));
            }

            offset = pointer_offset;
            continue;
        }

        let label_len = len_byte as usize;
        offset += 1;
        if !jumped {
            bytes_consumed += 1;
        }

        if offset + label_len > packet.len() {
            return Err(AppError::platform("DNS packet truncated in name label"));
        }

        let label = std::str::from_utf8(&packet[offset..offset + label_len])
            .map_err(|_| AppError::platform("invalid UTF-8 in DNS label"))?;
        labels.push(label.to_ascii_lowercase());

        offset += label_len;
        if !jumped {
            bytes_consumed += label_len;
        }
    }

    Ok((labels.join("."), bytes_consumed))
}

/// Response parse outcome.
#[derive(Debug)]
pub struct WireQueryOutcome {
    pub status: DnsQueryStatus,
    pub records: Vec<DnsRecord>,
}

/// Parses a raw DNS UDP response packet.
pub fn parse_dns_response(
    packet: &[u8],
    expected_tx_id: u16,
    query_type: DnsRecordType,
) -> Result<WireQueryOutcome, AppError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(AppError::platform("DNS response packet too short"));
    }

    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err(AppError::platform("DNS transaction ID mismatch"));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = (flags >> 15) & 1;
    if qr == 0 {
        return Err(AppError::platform("Received DNS query instead of response"));
    }

    let rcode = flags & 0x0F;
    if rcode == 3 {
        return Ok(WireQueryOutcome {
            status: DnsQueryStatus::NxDomain,
            records: Vec::new(),
        });
    } else if rcode == 2 {
        return Ok(WireQueryOutcome {
            status: DnsQueryStatus::ServerFailure,
            records: Vec::new(),
        });
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut cursor = DNS_HEADER_LEN;

    // Skip question section
    for _ in 0..qdcount {
        let (_, consumed) = parse_name(packet, cursor)?;
        cursor += consumed;
        cursor += 4; // QTYPE (2) + QCLASS (2)
        if cursor > packet.len() {
            return Err(AppError::platform(
                "DNS response truncated in question section",
            ));
        }
    }

    if ancount == 0 {
        return Ok(WireQueryOutcome {
            status: DnsQueryStatus::NoRecords,
            records: Vec::new(),
        });
    }

    let mut records = Vec::with_capacity(ancount.min(64));

    // Parse Answer RRs
    for _ in 0..ancount {
        if cursor >= packet.len() {
            break;
        }

        let (_, consumed) = parse_name(packet, cursor)?;
        cursor += consumed;

        if cursor + 10 > packet.len() {
            break;
        }

        let rr_type = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
        // skip rr_class (cursor + 2..cursor + 4)
        let ttl = u32::from_be_bytes([
            packet[cursor + 4],
            packet[cursor + 5],
            packet[cursor + 6],
            packet[cursor + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[cursor + 8], packet[cursor + 9]]) as usize;
        cursor += 10;

        if cursor + rdlength > packet.len() {
            break;
        }

        let rdata = &packet[cursor..cursor + rdlength];

        match (rr_type, query_type) {
            (1, DnsRecordType::A) if rdlength == 4 => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                records.push(DnsRecord::A {
                    ip,
                    ttl_s: Some(ttl),
                });
            }
            (28, DnsRecordType::Aaaa) if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                let ip = Ipv6Addr::from(octets);
                records.push(DnsRecord::Aaaa {
                    ip,
                    ttl_s: Some(ttl),
                });
            }
            (5, DnsRecordType::Cname) => {
                if let Ok((target, _)) = parse_name(packet, cursor) {
                    records.push(DnsRecord::Cname {
                        target,
                        ttl_s: Some(ttl),
                    });
                }
            }
            // Allow discovering CNAME records even when querying A or AAAA
            (5, _) => {
                if let Ok((target, _)) = parse_name(packet, cursor) {
                    records.push(DnsRecord::Cname {
                        target,
                        ttl_s: Some(ttl),
                    });
                }
            }
            _ => {}
        }

        cursor += rdlength;
    }

    let status = if records.is_empty() {
        DnsQueryStatus::NoRecords
    } else {
        DnsQueryStatus::Resolved
    };

    Ok(WireQueryOutcome { status, records })
}

/// Executes a single wire DNS UDP query against a designated server address.
pub fn execute_wire_query(
    server_addr: &str,
    domain: &str,
    record_type: DnsRecordType,
    timeout: Duration,
) -> Result<WireQueryOutcome, AppError> {
    let target_addr: SocketAddr = server_addr
        .parse()
        .map_err(|e| AppError::platform(format!("invalid server address '{server_addr}': {e}")))?;

    let bind_addr = if target_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| AppError::platform(format!("failed to bind UDP query socket: {e}")))?;

    socket.set_read_timeout(Some(timeout)).ok();
    socket.set_write_timeout(Some(timeout)).ok();

    let tx_id: u16 = rand::random();

    let query_bytes = build_dns_query(tx_id, domain, record_type)?;
    socket.send_to(&query_bytes, target_addr).map_err(|e| {
        AppError::platform(format!("failed to send DNS query to '{server_addr}': {e}"))
    })?;

    let deadline = std::time::Instant::now() + timeout;
    let mut buf = [0u8; MAX_PACKET_SIZE];
    let amt = loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(AppError::platform(format!(
                "DNS query timed out to '{server_addr}'"
            )));
        }
        let _ = socket.set_read_timeout(Some(deadline.saturating_duration_since(now)));

        let (received, src_addr) = socket.recv_from(&mut buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                AppError::platform(format!("DNS query timed out to '{server_addr}'"))
            } else {
                AppError::platform(format!("UDP recv error from '{server_addr}': {e}"))
            }
        })?;

        if src_addr == target_addr {
            break received;
        }
    };

    parse_dns_response(&buf[..amt], tx_id, record_type)
}
