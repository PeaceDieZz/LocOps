//! Loopback-safe TCP, HTTP, and `rustls` TLS diagnostic probes (LOC-0060).
//!
//! Security boundaries:
//! - HTTP and TLS probes ONLY connect to loopback addresses (`127.0.0.1`, `::1`, `localhost`)
//!   to prevent SSRF while diagnosing local Gateway listeners.
//! - Host headers and SNI names reject whitespace, CR/LF, NUL, and control characters.
//! - Response header capture uses strict allowlisting (`Server`, `Location`, `Content-Type`,
//!   `Via`, `Strict-Transport-Security`, `Alt-Svc`) and a 16 KiB read cap.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ProtocolVersion, SignatureScheme,
    StreamOwned,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use locops_core::domain::certificates::CertificateSource;
use locops_core::domain::diagnostics::{HttpProbeDetails, TcpProbeOutcome, TlsProbeDetails};
use locops_core::domain::AppError;
#[cfg(not(any(windows, target_os = "linux")))]
use locops_core::ports::CaTrustPort;
use locops_core::ports::NetworkProbePort;

#[cfg(not(any(windows, target_os = "linux")))]
use crate::ca_trust::NativeCaTrustAdapter;
use crate::x509_parser_adapter::parse_der_certificate;

const MAX_HTTP_PROBE_BYTES: usize = 16 * 1024;
const ALLOWED_RESPONSE_HEADERS: &[&str] = &[
    "server",
    "location",
    "content-type",
    "via",
    "strict-transport-security",
    "alt-svc",
];

/// Validates that `connect_host` targets strictly loopback to eliminate SSRF risk.
pub fn validate_loopback_connect_host(connect_host: &str) -> Result<String, AppError> {
    let trimmed = connect_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "Connect host contains invalid characters",
        ));
    }

    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1".to_string());
    }

    let ip: IpAddr = trimmed.parse().map_err(|_| {
        AppError::validation(format!(
            "Network diagnostic Gateway probes only accept loopback IP addresses or 'localhost', got '{connect_host}'"
        ))
    })?;
    if !ip.is_loopback() {
        return Err(AppError::validation(format!(
            "SSRF guard rejected non-loopback target '{connect_host}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates HTTP `Host` header / TLS SNI domain token against header injection.
pub fn validate_header_or_sni_host(host: &str) -> Result<String, AppError> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AppError::validation(
            "Host header / SNI domain length is invalid",
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '\r' | '\n' | '\0' | '/' | '\\')
    }) {
        return Err(AppError::validation(
            "Host header / SNI domain contains forbidden characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn sha256_colon_hex(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn connect_loopback_tcp(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<(TcpStream, Duration), String> {
    let safe_host = validate_loopback_connect_host(host).map_err(|e| e.message)?;
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 3000));
    let spec = if safe_host.contains(':') {
        format!("[{safe_host}]:{port}")
    } else {
        format!("{safe_host}:{port}")
    };

    let addrs: Vec<SocketAddr> = spec
        .to_socket_addrs()
        .map_err(|e| format!("Failed resolving {spec}: {e}"))?
        .filter(|addr| addr.ip().is_loopback())
        .collect();

    if addrs.is_empty() {
        return Err(format!("No loopback socket addresses resolved for {spec}"));
    }

    let start = Instant::now();
    let mut last_err = String::from("connection refused");
    for addr in addrs.into_iter().take(2) {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
                return Ok((stream, start.elapsed()));
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

struct ParsedHttpHead {
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    server_header: Option<String>,
    redirect_location: Option<String>,
    via_gateway: bool,
}

fn read_http_head_response<S: Read + Write>(
    stream: &mut S,
    method: &str,
    host_header: &str,
) -> Result<ParsedHttpHead, String> {
    let request = format!(
        "{method} / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: LocOps-Diagnostics/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("Failed writing HTTP diagnostic request: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_millis(2500);
    loop {
        if Instant::now() >= deadline {
            if !raw.is_empty() {
                break;
            }
            return Err("HTTP probe exceeded read deadline".to_string());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_HTTP_PROBE_BYTES.saturating_sub(raw.len());
                if remaining == 0 {
                    break;
                }
                let take = n.min(remaining);
                raw.extend_from_slice(&chunk[..take]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= MAX_HTTP_PROBE_BYTES {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !raw.is_empty() {
                    break;
                }
                return Err(format!("HTTP probe timed out: {e}"));
            }
            Err(e) => {
                if !raw.is_empty() {
                    break;
                }
                return Err(format!("HTTP probe read error: {e}"));
            }
        }
    }

    if raw.is_empty() {
        return Err("Empty HTTP response from local Gateway".to_string());
    }

    let text = String::from_utf8_lossy(&raw);
    let header_block = text.split("\r\n\r\n").next().unwrap_or(&text);
    let mut lines = header_block.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Missing HTTP status line".to_string())?;

    let mut status_parts = status_line.splitn(3, ' ');
    let _proto = status_parts.next().unwrap_or("");
    let code_str = status_parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line: {status_line}"))?;
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid HTTP status code: {code_str}"))?;
    let reason = status_parts.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    let mut server_header = None;
    let mut redirect_location = None;
    let mut via_gateway = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let clean_name = name.trim();
            let lower_name = clean_name.to_ascii_lowercase();
            let clean_val = val.trim().to_string();

            if lower_name == "server" {
                if clean_val.to_ascii_lowercase().contains("caddy") {
                    via_gateway = true;
                }
                server_header = Some(clean_val.clone());
            } else if lower_name == "location" {
                redirect_location = Some(clean_val.clone());
            } else if (lower_name == "via" || lower_name == "alt-svc")
                && clean_val.to_ascii_lowercase().contains("caddy")
            {
                via_gateway = true;
            }

            if ALLOWED_RESPONSE_HEADERS.contains(&lower_name.as_str()) {
                headers.push((lower_name, clean_val));
            }
        }
    }

    Ok(ParsedHttpHead {
        status_code,
        reason,
        headers,
        server_header,
        redirect_location,
        via_gateway,
    })
}

#[derive(Debug)]
struct DiagnosticCertVerifier {
    captured_chain_der: Arc<Mutex<Vec<Vec<u8>>>>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl DiagnosticCertVerifier {
    fn new(
        captured_chain_der: Arc<Mutex<Vec<Vec<u8>>>>,
        supported_algs: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            captured_chain_der,
            supported_algs,
        }
    }
}

impl ServerCertVerifier for DiagnosticCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured_chain_der.lock() {
            guard.clear();
            guard.push(end_entity.as_ref().to_vec());
            for inter in intermediates {
                guard.push(inter.as_ref().to_vec());
            }
        }
        // Scoped solely to this read-only diagnostic socket so LocOps can inspect
        // expired, untrusted Local CA, or SAN-mismatched certificates rather than failing opaquely.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn format_tls_version(version: Option<ProtocolVersion>) -> Option<String> {
    version.map(|v| match v {
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    })
}

/// Verifies a TLS certificate chain `[leaf, intermediates...]` against the OS trust store.
#[must_use]
pub fn verify_cert_chain_os_trusted(chain_der: &[Vec<u8>], sni_domain: &str) -> bool {
    if chain_der.is_empty() {
        return false;
    }

    #[cfg(windows)]
    {
        let _ = sni_domain;
        verify_windows_cert_chain(chain_der)
    }

    #[cfg(target_os = "linux")]
    {
        verify_linux_cert_chain(chain_der, sni_domain)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = sni_domain;
        let ca_trust = NativeCaTrustAdapter::new();
        chain_der.iter().any(|der| {
            let fp = sha256_colon_hex(der);
            ca_trust.check_ca_trust("", &fp).unwrap_or(false)
        })
    }
}

#[cfg(windows)]
fn verify_windows_cert_chain(chain_der: &[Vec<u8>]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertCreateCertificateContext,
        CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain,
        CertOpenStore, CERT_CHAIN_CACHE_END_CERT, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA,
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CERT_TRUST_INVALID_BASIC_CONSTRAINTS,
        CERT_TRUST_IS_EXPLICIT_DISTRUST, CERT_TRUST_IS_NOT_SIGNATURE_VALID,
        CERT_TRUST_IS_PARTIAL_CHAIN, CERT_TRUST_IS_REVOKED, CERT_TRUST_IS_UNTRUSTED_ROOT,
        X509_ASN_ENCODING,
    };

    const UNTRUSTED_MASK: u32 = CERT_TRUST_IS_UNTRUSTED_ROOT
        | CERT_TRUST_IS_PARTIAL_CHAIN
        | CERT_TRUST_IS_NOT_SIGNATURE_VALID
        | CERT_TRUST_IS_EXPLICIT_DISTRUST
        | CERT_TRUST_IS_REVOKED
        | CERT_TRUST_INVALID_BASIC_CONSTRAINTS;

    let Some(leaf) = chain_der.first() else {
        return false;
    };

    // SAFETY: `leaf` slice remains valid during `CertCreateCertificateContext`; all created
    // CryptoAPI contexts (`leaf_ctx`, `h_store`, `chain_ctx`) are checked for null and released
    // cleanly before returning.
    unsafe {
        let leaf_ctx =
            CertCreateCertificateContext(X509_ASN_ENCODING, leaf.as_ptr(), leaf.len() as u32);
        if leaf_ctx.is_null() {
            return false;
        }

        let h_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null());
        if !h_store.is_null() {
            for inter in chain_der.iter().skip(1) {
                let _ = CertAddEncodedCertificateToStore(
                    h_store,
                    X509_ASN_ENCODING,
                    inter.as_ptr(),
                    inter.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    std::ptr::null_mut(),
                );
            }
        }

        let mut chain_para: CERT_CHAIN_PARA = std::mem::zeroed();
        chain_para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;

        let mut chain_ctx: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        let ok = CertGetCertificateChain(
            std::ptr::null_mut(),
            leaf_ctx,
            std::ptr::null(),
            h_store,
            &chain_para,
            CERT_CHAIN_CACHE_END_CERT,
            std::ptr::null(),
            &mut chain_ctx,
        );

        let trusted = ok != 0
            && !chain_ctx.is_null()
            && (*chain_ctx).cChain > 0
            && ((*chain_ctx).TrustStatus.dwErrorStatus & UNTRUSTED_MASK) == 0;

        if !chain_ctx.is_null() {
            CertFreeCertificateChain(chain_ctx);
        }
        if !h_store.is_null() {
            let _ = CertCloseStore(h_store, 0);
        }
        CertFreeCertificateContext(leaf_ctx);

        trusted
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_cert_chain(chain_der: &[Vec<u8>], sni_domain: &str) -> bool {
    let mut root_store = rustls::RootCertStore::empty();

    let add_pem_bytes = |store: &mut rustls::RootCertStore, bytes: &[u8]| {
        for entry in x509_parser::pem::Pem::iter_from_buffer(bytes).flatten() {
            if entry.label == "CERTIFICATE" {
                let _ = store.add(CertificateDer::from(entry.contents));
            }
        }
    };

    for bundle_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = std::fs::read(bundle_path) {
            add_pem_bytes(&mut root_store, &bytes);
        }
    }

    let load_dir = |store: &mut rustls::RootCertStore, dir_path: &str| {
        if let Ok(entries) = std::fs::read_dir(dir_path) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(ext.as_deref(), Some("pem" | "crt")) {
                    if let Ok(bytes) = std::fs::read(&path) {
                        add_pem_bytes(store, &bytes);
                    }
                }
            }
        }
    };

    load_dir(&mut root_store, "/usr/local/share/ca-certificates");
    if root_store.is_empty() {
        load_dir(&mut root_store, "/etc/ssl/certs");
    }

    if root_store.is_empty() {
        return false;
    }

    let Ok(server_name) = ServerName::try_from(sni_domain.to_string()) else {
        return false;
    };

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
    else {
        return false;
    };

    let end_entity = CertificateDer::from(chain_der[0].as_slice());
    let intermediates: Vec<CertificateDer<'_>> = chain_der[1..]
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();

    verifier
        .verify_server_cert(
            &end_entity,
            &intermediates,
            &server_name,
            &[],
            UnixTime::now(),
        )
        .is_ok()
}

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

fn build_diagnostic_tls_config(
    captured_chain: Arc<Mutex<Vec<Vec<u8>>>>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(DiagnosticCertVerifier::new(
        captured_chain,
        provider.signature_verification_algorithms,
    ));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed configuring TLS protocol versions: {e}"))?;
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    #[test]
    fn test_ssrf_guard_rejects_non_loopback_across_all_trait_methods() {
        assert!(validate_loopback_connect_host("127.0.0.1").is_ok());
        assert!(validate_loopback_connect_host("::1").is_ok());
        assert!(validate_loopback_connect_host("[::1]").is_ok());
        assert!(validate_loopback_connect_host("localhost").is_ok());
        assert!(validate_loopback_connect_host("192.168.1.10").is_err());
        assert!(validate_loopback_connect_host("169.254.169.254").is_err());
        assert!(validate_loopback_connect_host("0.0.0.0").is_err());
        assert!(validate_loopback_connect_host("8.8.8.8").is_err());
        assert!(validate_loopback_connect_host("example.com").is_err());

        let adapter = NativeNetworkProbeAdapter::new();
        let tcp_res = adapter.probe_tcp("169.254.169.254", 80, 200);
        assert!(!tcp_res.reachable);
        assert!(tcp_res.error.unwrap_or_default().contains("loopback"));

        let http_res = adapter.probe_http_over_gateway("192.168.1.10", 80, "app.localhost", 200);
        assert!(http_res.status_code.is_none());
        assert!(http_res.error.unwrap_or_default().contains("loopback"));

        let (tls_res, tls_http) =
            adapter.probe_tls_and_https("192.168.1.10", 443, "app.localhost", None, None, 200);
        assert!(!tls_res.handshake_ok);
        assert!(tls_http.is_none());
        assert!(tls_res.error.unwrap_or_default().contains("loopback"));
    }

    #[test]
    fn test_header_injection_rejected_across_all_vectors() {
        assert!(validate_header_or_sni_host("app.localhost").is_ok());
        assert!(validate_header_or_sni_host("bad.localhost\r\nX-Injected: 1").is_err());
        assert!(validate_header_or_sni_host("bad\0.localhost").is_err());
        assert!(validate_header_or_sni_host("bad/path").is_err());
        assert!(validate_header_or_sni_host("bad\\path").is_err());
        assert!(validate_header_or_sni_host(&"a".repeat(254)).is_err());
        assert!(validate_header_or_sni_host("bad host").is_err());
        assert!(validate_header_or_sni_host("").is_err());

        let adapter = NativeNetworkProbeAdapter::new();
        let http_inj =
            adapter.probe_http_over_gateway("127.0.0.1", 80, "evil.local\r\nEvil: 1", 200);
        assert!(http_inj.status_code.is_none());
        assert!(http_inj.error.is_some());

        let (tls_inj, _) =
            adapter.probe_tls_and_https("127.0.0.1", 443, "evil.local/path", None, None, 200);
        assert!(!tls_inj.handshake_ok);
        assert!(tls_inj.error.is_some());
    }

    #[test]
    fn test_http_probe_inspects_request_allowlists_headers_and_caps_response_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured_req = Arc::new(Mutex::new(String::new()));
        let captured_req_clone = Arc::clone(&captured_req);

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let n = sock.read(&mut buf).unwrap_or(0);
                *captured_req_clone.lock().unwrap() =
                    String::from_utf8_lossy(&buf[..n]).to_string();
                let large_trailer = "X".repeat(32 * 1024);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nServer: Caddy\r\nLocation: https://app.localhost/\r\nSet-Cookie: session=SECRET_SESSION\r\nContent-Type: text/plain\r\n\r\n{large_trailer}"
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        let res = adapter.probe_http_over_gateway("127.0.0.1", port, "app.localhost", 1000);
        let _ = server_thread.join();

        let raw_req = captured_req.lock().unwrap().clone();
        assert!(raw_req.starts_with("HEAD / HTTP/1.1\r\n"));
        assert!(raw_req.contains("Host: app.localhost\r\n"));
        assert_eq!(res.status_code, Some(302));
        assert!(res.via_gateway);
        assert_eq!(
            res.redirect_location.as_deref(),
            Some("https://app.localhost/")
        );
        assert!(res.response_headers.iter().all(|(k, _)| k != "set-cookie"));
    }

    #[test]
    fn test_http_probe_retries_get_on_405() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf);
                    let resp = if idx == 0 {
                        "HTTP/1.1 405 Method Not Allowed\r\nServer: Caddy\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes());
                }
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        let res = adapter.probe_http_over_gateway("127.0.0.1", port, "app.localhost", 1000);
        let _ = server_thread.join();

        assert_eq!(res.method, "GET");
        assert_eq!(res.status_code, Some(200));
    }

    #[test]
    fn test_tls_probe_real_loopback_server_inspects_cert_and_https() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["app.localhost".to_string()]).unwrap();
        let cert_der = certified.cert.der().clone();
        let expected_fp = sha256_colon_hex(cert_der.as_ref());
        let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let conn = ServerConnection::new(server_cfg).unwrap();
                let mut tls = StreamOwned::new(conn, &mut sock);
                let _ = tls.conn.complete_io(&mut tls.sock);
                let mut req_buf = [0u8; 512];
                let _ = tls.read(&mut req_buf);
                let resp = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nSet-Cookie: sid=hidden\r\n\r\n";
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        let (tls_details, http_details) = adapter.probe_tls_and_https(
            "127.0.0.1",
            port,
            "app.localhost",
            Some(&expected_fp),
            Some(true),
            2000,
        );
        let _ = server_thread.join();

        assert!(tls_details.handshake_ok);
        assert!(tls_details.tls_version.is_some());
        assert!(tls_details.hostname_matches);
        assert!(!tls_details.is_expired);
        assert!(tls_details.is_caddy_local_ca);
        assert!(tls_details.os_trusted);
        assert_eq!(
            tls_details.cert_fingerprint_sha256.as_deref(),
            Some(expected_fp.as_str())
        );
        assert!(tls_details.cert_sans.contains(&"app.localhost".to_string()));

        let http = http_details.expect("HTTPS probe should run over active TLS stream");
        assert_eq!(http.scheme, "https");
        assert_eq!(http.status_code, Some(200));
        assert!(http.via_gateway);
        assert!(http.response_headers.iter().all(|(k, _)| k != "set-cookie"));
    }

    #[test]
    fn test_tls_probe_fails_gracefully_on_non_tls_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        let (tls, http) =
            adapter.probe_tls_and_https("127.0.0.1", port, "app.localhost", None, None, 1000);
        let _ = server_thread.join();

        assert!(!tls.handshake_ok);
        assert!(tls.error.is_some());
        assert!(http.is_none());
    }

    #[test]
    fn test_tls_probe_recognizes_caddy_local_ca_issuer_with_root_thumbprint_and_retries_405() {
        let mut params = rcgen::CertificateParams::new(vec!["app.localhost".to_string()]).unwrap();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "Caddy Local Authority - ECC Intermediate",
        );
        let kp = rcgen::KeyPair::generate().unwrap();
        let certified = params.self_signed(&kp).unwrap();
        let cert_der = certified.der().clone();
        let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, &mut sock);
                    let _ = tls.conn.complete_io(&mut tls.sock);
                    let mut req_buf = [0u8; 512];
                    let _ = tls.read(&mut req_buf);
                    let resp = if idx == 0 {
                        "HTTP/1.1 405 Method Not Allowed\r\nServer: Caddy\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                    };
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                }
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        // Deliberately pass a root thumbprint that differs from leaf/intermediate fingerprint
        let (tls_details, http_details) = adapter.probe_tls_and_https(
            "127.0.0.1",
            port,
            "app.localhost",
            Some("00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"),
            Some(true),
            2000,
        );
        let _ = server_thread.join();

        assert!(tls_details.handshake_ok);
        assert!(tls_details.is_caddy_local_ca);
        assert!(tls_details.os_trusted);

        let http = http_details.expect("HTTPS probe should retry 405 with GET");
        assert_eq!(http.method, "GET");
        assert_eq!(http.status_code, Some(200));
    }

    #[test]
    fn test_verify_cert_chain_os_trusted_rejects_empty_and_untrusted_self_signed() {
        assert!(!verify_cert_chain_os_trusted(&[], "app.localhost"));

        let certified =
            rcgen::generate_simple_self_signed(vec!["app.localhost".to_string()]).unwrap();
        let chain = vec![certified.cert.der().as_ref().to_vec()];
        assert!(!verify_cert_chain_os_trusted(&chain, "app.localhost"));
    }

    #[test]
    fn test_tls_probe_marks_untrusted_non_caddy_cert_as_untrusted_and_retries_501() {
        let mut params = rcgen::CertificateParams::new(vec!["app.localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Custom Self Signed Root");
        let kp = rcgen::KeyPair::generate().unwrap();
        let certified = params.self_signed(&kp).unwrap();
        let cert_der = certified.der().clone();
        let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, &mut sock);
                    let _ = tls.conn.complete_io(&mut tls.sock);
                    let mut req_buf = [0u8; 512];
                    let _ = tls.read(&mut req_buf);
                    let resp = if idx == 0 {
                        "HTTP/1.1 501 Not Implemented\r\nServer: Caddy\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                    };
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                }
            }
        });

        let adapter = NativeNetworkProbeAdapter::new();
        let (tls_details, http_details) =
            adapter.probe_tls_and_https("127.0.0.1", port, "app.localhost", None, None, 2000);
        let _ = server_thread.join();

        assert!(tls_details.handshake_ok);
        assert!(!tls_details.is_caddy_local_ca);
        assert!(!tls_details.os_trusted);

        let http = http_details.expect("HTTPS probe should retry 501 with GET");
        assert_eq!(http.method, "GET");
        assert_eq!(http.status_code, Some(200));
    }

    #[test]
    fn test_probe_loopback_tls_leaf_der_captures_leaf_certificate() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["leaf.localhost".to_string()]).unwrap();
        let expected_der = certified.cert.der().as_ref().to_vec();
        let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certified.cert.der().clone()], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_loopback_tcp_listening(port, 500));

        let server_thread = std::thread::spawn(move || {
            // Drain the check connection from `is_loopback_tcp_listening` then handle TLS.
            if let Ok((_probe_sock, _)) = listener.accept() {}
            if let Ok((mut sock, _)) = listener.accept() {
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = StreamOwned::new(conn, &mut sock);
                let _ = tls.conn.complete_io(&mut tls.sock);
            }
        });

        let captured = probe_loopback_tls_leaf_der(port, "leaf.localhost", 1000)
            .expect("should capture leaf DER certificate");
        let _ = server_thread.join();

        assert_eq!(captured, expected_der);
        assert!(probe_loopback_tls_leaf_der(port, "bad\r\nsni", 200).is_none());
    }
}
