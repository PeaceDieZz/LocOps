use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::domain::diagnostics::{HttpProbeDetails, TcpProbeOutcome, TlsProbeDetails};
use crate::ports::diagnostics::NetworkProbePort;

/// Deterministic in-memory test double for `NetworkProbePort`.
#[derive(Debug, Default)]
pub struct InMemoryNetworkProbeAdapter {
    pub tcp_results: Mutex<BTreeMap<u16, TcpProbeOutcome>>,
    pub http_result: Mutex<Option<HttpProbeDetails>>,
    pub tls_result: Mutex<Option<(TlsProbeDetails, Option<HttpProbeDetails>)>>,
}

impl InMemoryNetworkProbeAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl NetworkProbePort for InMemoryNetworkProbeAdapter {
    fn probe_tcp(&self, host: &str, port: u16, _timeout_ms: u64) -> TcpProbeOutcome {
        if let Some(found) = self
            .tcp_results
            .lock()
            .ok()
            .and_then(|m| m.get(&port).cloned())
        {
            return found;
        }
        TcpProbeOutcome {
            address: format!("{host}:{port}"),
            reachable: false,
            latency_ms: None,
            error: Some("no mock tcp result configured".to_string()),
        }
    }

    fn probe_http_over_gateway(
        &self,
        _connect_host: &str,
        port: u16,
        host_header: &str,
        _timeout_ms: u64,
    ) -> HttpProbeDetails {
        if let Some(found) = self.http_result.lock().ok().and_then(|g| g.clone()) {
            return found;
        }
        HttpProbeDetails {
            scheme: "http".to_string(),
            host_header: host_header.to_string(),
            port,
            method: "HEAD".to_string(),
            status_code: Some(200),
            status_reason: Some("OK".to_string()),
            latency_ms: Some(4),
            redirect_location: None,
            server_header: Some("Caddy".to_string()),
            via_gateway: true,
            response_headers: vec![("server".to_string(), "Caddy".to_string())],
            error: None,
        }
    }

    fn probe_tls_and_https(
        &self,
        _connect_host: &str,
        port: u16,
        sni_domain: &str,
        _expected_ca_thumbprint: Option<&str>,
        caddy_ca_trusted: Option<bool>,
        _timeout_ms: u64,
    ) -> (TlsProbeDetails, Option<HttpProbeDetails>) {
        if let Some(found) = self.tls_result.lock().ok().and_then(|g| g.clone()) {
            return found;
        }
        (
            TlsProbeDetails {
                sni_domain: sni_domain.to_string(),
                port,
                handshake_ok: true,
                tls_version: Some("TLSv1.3".to_string()),
                alpn: Some("http/1.1".to_string()),
                cert_subject_cn: Some(sni_domain.to_string()),
                cert_issuer: Some("Caddy Local Authority".to_string()),
                cert_sans: vec![sni_domain.to_string()],
                cert_fingerprint_sha256: Some("AA:BB".to_string()),
                not_before_epoch_s: Some(0),
                not_after_epoch_s: Some(4_000_000_000),
                days_until_expiry: Some(90),
                is_expired: false,
                hostname_matches: true,
                os_trusted: caddy_ca_trusted.unwrap_or(true),
                is_caddy_local_ca: true,
                chain_length: 2,
                latency_ms: Some(6),
                error: None,
            },
            Some(HttpProbeDetails {
                scheme: "https".to_string(),
                host_header: sni_domain.to_string(),
                port,
                method: "HEAD".to_string(),
                status_code: Some(200),
                status_reason: Some("OK".to_string()),
                latency_ms: Some(8),
                redirect_location: None,
                server_header: Some("Caddy".to_string()),
                via_gateway: true,
                response_headers: vec![("server".to_string(), "Caddy".to_string())],
                error: None,
            }),
        )
    }
}
