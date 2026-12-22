//! DNS-over-HTTPS (DoH) fallback resolver using fixed trusted public JSON endpoints.
//!
//! Used exclusively for public domain diagnostics when local UDP/53 queries are intercepted
//! by a VPN/proxy TUN Fake-IP resolver (`198.18.0.0/15`) or fail to respond.

use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{DnsRecord, DnsRecordType};
use serde::Deserialize;

const MAX_DOH_RESPONSE_BYTES: usize = 64 * 1024;

/// Strictly pinned public HTTPS DoH JSON endpoints (prevents SSRF from user/runtime inputs).
pub const DOH_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
];

#[derive(Debug, Deserialize)]
struct DohJsonResponse {
    #[serde(rename = "Status")]
    status: Option<u32>,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswerItem>,
}

#[derive(Debug, Deserialize)]
struct DohAnswerItem {
    #[serde(rename = "type")]
    rr_type: u16,
    #[serde(rename = "TTL")]
    ttl: Option<u32>,
    data: String,
}

fn record_type_param(record_type: DnsRecordType) -> &'static str {
    match record_type {
        DnsRecordType::A => "A",
        DnsRecordType::Aaaa => "AAAA",
        DnsRecordType::Cname => "CNAME",
    }
}

/// Parses an RFC 8484 / DNS JSON API response body into `DnsRecord` entries.
pub fn parse_doh_json_response(
    body: &str,
    record_type: DnsRecordType,
) -> Result<Vec<DnsRecord>, AppError> {
    let parsed: DohJsonResponse = serde_json::from_str(body)
        .map_err(|e| AppError::platform(format!("invalid DoH JSON response: {e}")))?;

    match parsed.status.unwrap_or(0) {
        0 => {}
        3 => return Ok(Vec::new()), // NXDOMAIN
        code => {
            return Err(AppError::platform(format!(
                "DoH resolver returned DNS error status {code}"
            )));
        }
    }

    let mut records = Vec::new();
    for item in parsed.answer {
        let trimmed = item.data.trim();
        match (item.rr_type, record_type) {
            (1, DnsRecordType::A) => {
                if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                    records.push(DnsRecord::A {
                        ip,
                        ttl_s: item.ttl,
                    });
                }
            }
            (28, DnsRecordType::Aaaa) => {
                if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
                    records.push(DnsRecord::Aaaa {
                        ip,
                        ttl_s: item.ttl,
                    });
                }
            }
            (5, _) => {
                let target = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if !target.is_empty() {
                    records.push(DnsRecord::Cname {
                        target,
                        ttl_s: item.ttl,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(records)
}

/// Queries the pinned public HTTPS DoH endpoints in order until one succeeds.
pub fn execute_doh_query(
    domain: &str,
    record_type: DnsRecordType,
    timeout: Duration,
) -> Result<Vec<DnsRecord>, AppError> {
    let clean_domain = domain.trim().trim_end_matches('.');
    if clean_domain.is_empty() || clean_domain.contains(['/', '?', '#', '&', ' ']) {
        return Err(AppError::validation("invalid domain for DoH query"));
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .user_agent("LocOps-Diagnostics/1.0")
        .build()
        .map_err(|e| AppError::platform(format!("failed to construct DoH client: {e}")))?;

    let rr_param = record_type_param(record_type);
    let mut last_err: Option<AppError> = None;

    for endpoint in DOH_ENDPOINTS {
        let url = format!("{endpoint}?name={clean_domain}&type={rr_param}");
        let req = client.get(&url).header("Accept", "application/dns-json");

        match req.send() {
            Ok(resp) => {
                if !resp.status().is_success() {
                    last_err = Some(AppError::platform(format!(
                        "DoH endpoint '{endpoint}' returned HTTP {}",
                        resp.status()
                    )));
                    continue;
                }
                let mut buf = Vec::with_capacity(4096);
                let limit = (MAX_DOH_RESPONSE_BYTES + 1) as u64;
                if let Err(e) = resp.take(limit).read_to_end(&mut buf) {
                    last_err = Some(AppError::platform(format!(
                        "failed reading DoH response from '{endpoint}': {e}"
                    )));
                    continue;
                }
                if buf.len() > MAX_DOH_RESPONSE_BYTES {
                    last_err = Some(AppError::platform(format!(
                        "DoH response from '{endpoint}' exceeded {MAX_DOH_RESPONSE_BYTES} bytes"
                    )));
                    continue;
                }
                let body = match std::str::from_utf8(&buf) {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = Some(AppError::platform(format!(
                            "non-UTF8 DoH response from '{endpoint}': {e}"
                        )));
                        continue;
                    }
                };
                match parse_doh_json_response(body, record_type) {
                    Ok(records) => return Ok(records),
                    Err(err) => last_err = Some(err),
                }
            }
            Err(e) => {
                last_err = Some(AppError::platform(format!(
                    "DoH request to '{endpoint}' failed: {e}"
                )));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| AppError::platform("all DoH endpoints failed")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_doh_a_and_cname_records() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                { "name": "app.example.com.", "type": 5, "TTL": 120, "data": "edge.example.net." },
                { "name": "edge.example.net.", "type": 1, "TTL": 300, "data": "95.27.15.120" }
            ]
        }"#;
        let recs = parse_doh_json_response(json, DnsRecordType::A).expect("parse A");
        assert_eq!(recs.len(), 2);
        assert_eq!(
            recs[0],
            DnsRecord::Cname {
                target: "edge.example.net".to_string(),
                ttl_s: Some(120)
            }
        );
        assert_eq!(
            recs[1],
            DnsRecord::A {
                ip: "95.27.15.120".parse().unwrap(),
                ttl_s: Some(300)
            }
        );
    }

    #[test]
    fn parses_doh_aaaa_and_nxdomain_safely() {
        let aaaa_json = r#"{
            "Status": 0,
            "Answer": [
                { "name": "v6.example.com.", "type": 28, "TTL": 60, "data": "2001:db8::1" }
            ]
        }"#;
        let recs = parse_doh_json_response(aaaa_json, DnsRecordType::Aaaa).expect("parse AAAA");
        assert_eq!(
            recs,
            vec![DnsRecord::Aaaa {
                ip: "2001:db8::1".parse().unwrap(),
                ttl_s: Some(60)
            }]
        );

        let nx_json = r#"{ "Status": 3 }"#;
        let nx = parse_doh_json_response(nx_json, DnsRecordType::A).expect("parse NXDOMAIN");
        assert!(nx.is_empty());

        assert!(parse_doh_json_response("{invalid", DnsRecordType::A).is_err());
    }
}
