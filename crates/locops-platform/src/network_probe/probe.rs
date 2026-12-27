use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::{ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;

use crate::x509_parser_adapter::parse_der_certificate;
use locops_core::domain::certificates::CertificateSource;
use locops_core::domain::diagnostics::{HttpProbeDetails, TcpProbeOutcome, TlsProbeDetails};
use locops_core::ports::NetworkProbePort;

use super::tls::{build_diagnostic_tls_config, format_tls_version, verify_cert_chain_os_trusted};
use super::{
    connect_loopback_tcp, read_http_head_response, sha256_colon_hex, validate_header_or_sni_host,
    validate_loopback_connect_host, ParsedHttpHead,
};

/// Native platform network probe adapter enforcing loopback HTTP/TLS bounds.
#[derive(Debug, Clone, Default)]
pub struct NativeNetworkProbeAdapter;

impl NativeNetworkProbeAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Returns true when a loopback TCP listener (`127.0.0.1:<port>`) accepts connections within `timeout_ms`.
#[must_use]
pub fn is_loopback_tcp_listening(port: u16, timeout_ms: u64) -> bool {
    connect_loopback_tcp("127.0.0.1", port, timeout_ms).is_ok()
}

/// Performs a loopback-only TLS handshake (`127.0.0.1:<port>`) with the validated `sni_domain`
/// and returns the presented leaf certificate DER bytes without sending an HTTP request.
#[must_use]
pub fn probe_loopback_tls_leaf_der(
    port: u16,
    sni_domain: &str,
    timeout_ms: u64,
) -> Option<Vec<u8>> {
    let safe_sni = validate_header_or_sni_host(sni_domain).ok()?;
    let server_name = ServerName::try_from(safe_sni).ok()?;
    let (tcp, _) = connect_loopback_tcp("127.0.0.1", port, timeout_ms).ok()?;
    let captured_chain = Arc::new(Mutex::new(Vec::new()));
    let tls_config = build_diagnostic_tls_config(Arc::clone(&captured_chain)).ok()?;
    let conn = ClientConnection::new(tls_config, server_name).ok()?;
    let mut tls_stream = StreamOwned::new(conn, tcp);
    tls_stream.conn.complete_io(&mut tls_stream.sock).ok()?;
    let chain = captured_chain.lock().ok()?;
    chain.first().cloned()
}

impl NetworkProbePort for NativeNetworkProbeAdapter {
    fn probe_tcp(&self, host: &str, port: u16, timeout_ms: u64) -> TcpProbeOutcome {
        let safe_host = match validate_loopback_connect_host(host) {
            Ok(h) => h,
            Err(e) => {
                return TcpProbeOutcome {
                    address: format!("{host}:{port}"),
                    reachable: false,
                    latency_ms: None,
                    error: Some(e.message),
                };
            }
        };
        let addr_spec = if safe_host.contains(':') {
            format!("[{safe_host}]:{port}")
        } else {
            format!("{safe_host}:{port}")
        };
        let start = Instant::now();
        let addrs: Vec<SocketAddr> = match addr_spec.to_socket_addrs() {
            Ok(iter) => iter.filter(|addr| addr.ip().is_loopback()).collect(),
            Err(e) => {
                return TcpProbeOutcome {
                    address: addr_spec,
                    reachable: false,
                    latency_ms: None,
                    error: Some(e.to_string()),
                };
            }
        };

        if addrs.is_empty() {
            return TcpProbeOutcome {
                address: addr_spec,
                reachable: false,
                latency_ms: None,
                error: Some("No socket addresses resolved".to_string()),
            };
        }

        let timeout = Duration::from_millis(timeout_ms.clamp(200, 3000));
        let mut last_err = None;
        for addr in addrs.into_iter().take(2) {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(_) => {
                    return TcpProbeOutcome {
                        address: addr_spec,
                        reachable: true,
                        latency_ms: Some(start.elapsed().as_millis().max(1) as u64),
                        error: None,
                    };
                }
                Err(e) => last_err = Some(e.to_string()),
            }
        }

        TcpProbeOutcome {
            address: addr_spec,
            reachable: false,
            latency_ms: None,
            error: last_err,
        }
    }

    fn probe_http_over_gateway(
        &self,
        connect_host: &str,
        port: u16,
        host_header: &str,
        timeout_ms: u64,
    ) -> HttpProbeDetails {
        let safe_host = match validate_header_or_sni_host(host_header) {
            Ok(h) => h,
            Err(e) => {
                return HttpProbeDetails {
                    scheme: "http".to_string(),
                    host_header: host_header.to_string(),
                    port,
                    method: "HEAD".to_string(),
                    status_code: None,
                    status_reason: None,
                    latency_ms: None,
                    redirect_location: None,
                    server_header: None,
                    via_gateway: false,
                    response_headers: Vec::new(),
                    error: Some(e.message),
                };
            }
        };

        let start = Instant::now();
        let (mut stream, _) = match connect_loopback_tcp(connect_host, port, timeout_ms) {
            Ok(ok) => ok,
            Err(err) => {
                return HttpProbeDetails {
                    scheme: "http".to_string(),
                    host_header: safe_host,
                    port,
                    method: "HEAD".to_string(),
                    status_code: None,
                    status_reason: None,
                    latency_ms: None,
                    redirect_location: None,
                    server_header: None,
                    via_gateway: false,
                    response_headers: Vec::new(),
                    error: Some(err),
                };
            }
        };

        let mut method_used = "HEAD";
        let first = read_http_head_response(&mut stream, "HEAD", &safe_host);
        let parsed = match first {
            Ok(ParsedHttpHead {
                status_code: 405 | 501,
                ..
            }) => {
                method_used = "GET";
                match connect_loopback_tcp(connect_host, port, timeout_ms) {
                    Ok((mut retry_stream, _)) => {
                        read_http_head_response(&mut retry_stream, "GET", &safe_host)
                    }
                    Err(e) => Err(e),
                }
            }
            other => other,
        };

        match parsed {
            Ok(head) => HttpProbeDetails {
                scheme: "http".to_string(),
                host_header: safe_host,
                port,
                method: method_used.to_string(),
                status_code: Some(head.status_code),
                status_reason: (!head.reason.is_empty()).then_some(head.reason),
                latency_ms: Some(start.elapsed().as_millis().max(1) as u64),
                redirect_location: head.redirect_location,
                server_header: head.server_header,
                via_gateway: head.via_gateway,
                response_headers: head.headers,
                error: None,
            },
            Err(err) => HttpProbeDetails {
                scheme: "http".to_string(),
                host_header: safe_host,
                port,
                method: method_used.to_string(),
                status_code: None,
                status_reason: None,
                latency_ms: Some(start.elapsed().as_millis().max(1) as u64),
                redirect_location: None,
                server_header: None,
                via_gateway: false,
                response_headers: Vec::new(),
                error: Some(err),
            },
        }
    }

    fn probe_tls_and_https(
        &self,
        connect_host: &str,
        port: u16,
        sni_domain: &str,
        expected_ca_thumbprint: Option<&str>,
        caddy_ca_trusted: Option<bool>,
        timeout_ms: u64,
    ) -> (TlsProbeDetails, Option<HttpProbeDetails>) {
        let safe_sni = match validate_header_or_sni_host(sni_domain) {
            Ok(h) => h,
            Err(e) => {
                return (
                    TlsProbeDetails {
                        sni_domain: sni_domain.to_string(),
                        port,
                        handshake_ok: false,
                        tls_version: None,
                        alpn: None,
                        cert_subject_cn: None,
                        cert_issuer: None,
                        cert_sans: Vec::new(),
                        cert_fingerprint_sha256: None,
                        not_before_epoch_s: None,
                        not_after_epoch_s: None,
                        days_until_expiry: None,
                        is_expired: false,
                        hostname_matches: false,
                        os_trusted: false,
                        is_caddy_local_ca: false,
                        chain_length: 0,
                        latency_ms: None,
                        error: Some(e.message),
                    },
                    None,
                );
            }
        };

        let server_name = match ServerName::try_from(safe_sni.clone()) {
            Ok(sn) => sn,
            Err(e) => {
                return (
                    TlsProbeDetails {
                        sni_domain: safe_sni,
                        port,
                        handshake_ok: false,
                        tls_version: None,
                        alpn: None,
                        cert_subject_cn: None,
                        cert_issuer: None,
                        cert_sans: Vec::new(),
                        cert_fingerprint_sha256: None,
                        not_before_epoch_s: None,
                        not_after_epoch_s: None,
                        days_until_expiry: None,
                        is_expired: false,
                        hostname_matches: false,
                        os_trusted: false,
                        is_caddy_local_ca: false,
                        chain_length: 0,
                        latency_ms: None,
                        error: Some(format!("Invalid SNI server name: {e}")),
                    },
                    None,
                );
            }
        };

        let start = Instant::now();
        let (tcp, _) = match connect_loopback_tcp(connect_host, port, timeout_ms) {
            Ok(ok) => ok,
            Err(err) => {
                return (
                    TlsProbeDetails {
                        sni_domain: safe_sni,
                        port,
                        handshake_ok: false,
                        tls_version: None,
                        alpn: None,
                        cert_subject_cn: None,
                        cert_issuer: None,
                        cert_sans: Vec::new(),
                        cert_fingerprint_sha256: None,
                        not_before_epoch_s: None,
                        not_after_epoch_s: None,
                        days_until_expiry: None,
                        is_expired: false,
                        hostname_matches: false,
                        os_trusted: false,
                        is_caddy_local_ca: false,
                        chain_length: 0,
                        latency_ms: None,
                        error: Some(err),
                    },
                    None,
                );
            }
        };

        let captured_chain = Arc::new(Mutex::new(Vec::new()));
        let tls_config = match build_diagnostic_tls_config(Arc::clone(&captured_chain)) {
            Ok(cfg) => cfg,
            Err(err_msg) => {
                return (
                    TlsProbeDetails {
                        sni_domain: safe_sni,
                        port,
                        handshake_ok: false,
                        tls_version: None,
                        alpn: None,
                        cert_subject_cn: None,
                        cert_issuer: None,
                        cert_sans: Vec::new(),
                        cert_fingerprint_sha256: None,
                        not_before_epoch_s: None,
                        not_after_epoch_s: None,
                        days_until_expiry: None,
                        is_expired: false,
                        hostname_matches: false,
                        os_trusted: false,
                        is_caddy_local_ca: false,
                        chain_length: 0,
                        latency_ms: None,
                        error: Some(err_msg),
                    },
                    None,
                );
            }
        };

        let conn = match ClientConnection::new(Arc::clone(&tls_config), server_name.clone()) {
            Ok(c) => c,
            Err(e) => {
                return (
                    TlsProbeDetails {
                        sni_domain: safe_sni,
                        port,
                        handshake_ok: false,
                        tls_version: None,
                        alpn: None,
                        cert_subject_cn: None,
                        cert_issuer: None,
                        cert_sans: Vec::new(),
                        cert_fingerprint_sha256: None,
                        not_before_epoch_s: None,
                        not_after_epoch_s: None,
                        days_until_expiry: None,
                        is_expired: false,
                        hostname_matches: false,
                        os_trusted: false,
                        is_caddy_local_ca: false,
                        chain_length: 0,
                        latency_ms: None,
                        error: Some(format!("Failed initializing TLS client: {e}")),
                    },
                    None,
                );
            }
        };

        let mut tls_stream = StreamOwned::new(conn, tcp);
        if let Err(e) = tls_stream.conn.complete_io(&mut tls_stream.sock) {
            return (
                TlsProbeDetails {
                    sni_domain: safe_sni,
                    port,
                    handshake_ok: false,
                    tls_version: None,
                    alpn: None,
                    cert_subject_cn: None,
                    cert_issuer: None,
                    cert_sans: Vec::new(),
                    cert_fingerprint_sha256: None,
                    not_before_epoch_s: None,
                    not_after_epoch_s: None,
                    days_until_expiry: None,
                    is_expired: false,
                    hostname_matches: false,
                    os_trusted: false,
                    is_caddy_local_ca: false,
                    chain_length: 0,
                    latency_ms: Some(start.elapsed().as_millis().max(1) as u64),
                    error: Some(format!("TLS handshake failed: {e}")),
                },
                None,
            );
        }

        let handshake_ms = start.elapsed().as_millis().max(1) as u64;
        let tls_version = format_tls_version(tls_stream.conn.protocol_version());
        let alpn = tls_stream
            .conn
            .alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).to_string());

        let chain_snapshot = captured_chain.lock().map(|g| g.clone()).unwrap_or_default();
        let chain_length = chain_snapshot.len();

        let (
            cert_subject_cn,
            cert_issuer,
            cert_sans,
            cert_fingerprint_sha256,
            not_before_epoch_s,
            not_after_epoch_s,
            days_until_expiry,
            is_expired,
            hostname_matches,
            is_caddy_local_ca,
            os_trusted,
        ) = if let Some(leaf_der) = chain_snapshot.first() {
            match parse_der_certificate(leaf_der, CertificateSource::SelfSigned) {
                Ok(meta) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let expired = now >= meta.not_after_epoch_s || now < meta.not_before_epoch_s;
                    let matches = meta.matches_domain(&safe_sni);

                    let clean_expected_fp = expected_ca_thumbprint
                        .unwrap_or("")
                        .replace([':', ' '], "")
                        .to_ascii_uppercase();
                    let chain_matches_expected_ca = !clean_expected_fp.is_empty()
                        && chain_snapshot.iter().any(|der| {
                            sha256_colon_hex(der)
                                .replace(':', "")
                                .eq_ignore_ascii_case(&clean_expected_fp)
                        });
                    let issuer_mentions_caddy = meta
                        .issuer
                        .to_ascii_lowercase()
                        .contains("caddy local authority");
                    let chain_mentions_caddy_ca = issuer_mentions_caddy
                        || chain_snapshot.iter().skip(1).any(|der| {
                            parse_der_certificate(der, CertificateSource::SelfSigned)
                                .map(|m| {
                                    m.subject_cn
                                        .to_ascii_lowercase()
                                        .contains("caddy local authority")
                                        || m.issuer
                                            .to_ascii_lowercase()
                                            .contains("caddy local authority")
                                })
                                .unwrap_or(false)
                        });
                    let is_local_ca = chain_matches_expected_ca || chain_mentions_caddy_ca;

                    let trusted = if is_local_ca && caddy_ca_trusted == Some(true) {
                        true
                    } else {
                        verify_cert_chain_os_trusted(&chain_snapshot, &safe_sni)
                    };

                    (
                        Some(meta.subject_cn),
                        Some(meta.issuer),
                        meta.sans,
                        Some(meta.fingerprint_sha256),
                        Some(meta.not_before_epoch_s),
                        Some(meta.not_after_epoch_s),
                        Some(meta.days_until_expiry),
                        expired,
                        matches,
                        is_local_ca,
                        trusted,
                    )
                }
                Err(_) => (
                    None,
                    None,
                    Vec::new(),
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    false,
                    false,
                ),
            }
        } else {
            (
                None,
                None,
                Vec::new(),
                None,
                None,
                None,
                None,
                false,
                false,
                false,
                false,
            )
        };

        let tls_details = TlsProbeDetails {
            sni_domain: safe_sni.clone(),
            port,
            handshake_ok: true,
            tls_version,
            alpn,
            cert_subject_cn,
            cert_issuer,
            cert_sans,
            cert_fingerprint_sha256,
            not_before_epoch_s,
            not_after_epoch_s,
            days_until_expiry,
            is_expired,
            hostname_matches,
            os_trusted,
            is_caddy_local_ca,
            chain_length,
            latency_ms: Some(handshake_ms),
            error: None,
        };

        let http_start = Instant::now();
        let mut method_used = "HEAD";
        let first_http = read_http_head_response(&mut tls_stream, "HEAD", &safe_sni);
        let parsed_http = match first_http {
            Ok(ParsedHttpHead {
                status_code: 405 | 501,
                ..
            }) => {
                method_used = "GET";
                match connect_loopback_tcp(connect_host, port, timeout_ms) {
                    Ok((retry_tcp, _)) => match ClientConnection::new(tls_config, server_name) {
                        Ok(retry_conn) => {
                            let mut retry_tls = StreamOwned::new(retry_conn, retry_tcp);
                            if let Err(e) = retry_tls.conn.complete_io(&mut retry_tls.sock) {
                                Err(format!("TLS handshake retry failed: {e}"))
                            } else {
                                read_http_head_response(&mut retry_tls, "GET", &safe_sni)
                            }
                        }
                        Err(e) => Err(format!("Failed initializing TLS retry client: {e}")),
                    },
                    Err(e) => Err(e),
                }
            }
            other => other,
        };

        let http_details = match parsed_http {
            Ok(head) => HttpProbeDetails {
                scheme: "https".to_string(),
                host_header: safe_sni,
                port,
                method: method_used.to_string(),
                status_code: Some(head.status_code),
                status_reason: (!head.reason.is_empty()).then_some(head.reason),
                latency_ms: Some(http_start.elapsed().as_millis().max(1) as u64),
                redirect_location: head.redirect_location,
                server_header: head.server_header,
                via_gateway: head.via_gateway,
                response_headers: head.headers,
                error: None,
            },
            Err(err) => HttpProbeDetails {
                scheme: "https".to_string(),
                host_header: safe_sni,
                port,
                method: method_used.to_string(),
                status_code: None,
                status_reason: None,
                latency_ms: Some(http_start.elapsed().as_millis().max(1) as u64),
                redirect_location: None,
                server_header: None,
                via_gateway: false,
                response_headers: Vec::new(),
                error: Some(err),
            },
        };

        (tls_details, Some(http_details))
    }
}
