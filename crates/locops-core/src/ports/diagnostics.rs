//! Abstract port for loopback-safe HTTP, HTTPS/TLS, and TCP network diagnostic probes (LOC-0060).

use crate::domain::diagnostics::{HttpProbeDetails, TcpProbeOutcome, TlsProbeDetails};

/// Platform-implemented probe adapter for network diagnostics.
///
/// Implementations must enforce strict loopback target boundaries (no external SSRF),
/// header injection validation, bounded timeouts, and safe header allowlisting.
pub trait NetworkProbePort: std::fmt::Debug + Send + Sync {
    /// Checks TCP reachability to a local socket address within `timeout_ms`.
    fn probe_tcp(&self, host: &str, port: u16, timeout_ms: u64) -> TcpProbeOutcome;

    /// Performs a bounded plain HTTP HEAD (falling back to GET on 405) probe against the
    /// loopback Gateway listener using the requested `Host` header.
    fn probe_http_over_gateway(
        &self,
        connect_host: &str,
        port: u16,
        host_header: &str,
        timeout_ms: u64,
    ) -> HttpProbeDetails;

    /// Performs a real TLS handshake against the loopback Gateway listener using SNI `sni_domain`,
    /// inspects the presented certificate chain, and executes a bounded HTTPS probe.
    fn probe_tls_and_https(
        &self,
        connect_host: &str,
        port: u16,
        sni_domain: &str,
        expected_ca_thumbprint: Option<&str>,
        caddy_ca_trusted: Option<bool>,
        timeout_ms: u64,
    ) -> (TlsProbeDetails, Option<HttpProbeDetails>);
}
