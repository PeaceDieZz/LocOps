//! Native DNS resolver implementation combining OS system resolution and RFC wire queries.

use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{DnsRecord, DnsRecordType};
use locops_core::domain::models::DomainName;
use locops_core::ports::DnsResolverPort;

use super::doh_client::execute_doh_query;
use super::wire_client::{execute_wire_query, FALLBACK_RESOLVERS};

/// Native DNS resolver combining system OS resolution with RFC wire queries.
#[derive(Debug, Clone)]
pub struct NativeDnsResolver {
    upstream_resolvers: Vec<String>,
    query_timeout: Duration,
}

impl Default for NativeDnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeDnsResolver {
    /// Creates a resolver with standard public fallback upstreams.
    #[must_use]
    pub fn new() -> Self {
        Self {
            upstream_resolvers: FALLBACK_RESOLVERS.iter().map(|s| s.to_string()).collect(),
            query_timeout: Duration::from_millis(800),
        }
    }

    /// Creates a resolver with custom upstream DNS servers and timeout.
    #[must_use]
    pub fn with_resolvers(upstreams: Vec<String>, timeout: Duration) -> Self {
        Self {
            upstream_resolvers: upstreams,
            query_timeout: timeout,
        }
    }
}

/// Returns true if a domain is single-label or uses a local/reserved suffix that should never
/// be forwarded to public recursive DNS resolvers (`1.1.1.1` / `8.8.8.8`).
#[must_use]
pub fn is_local_or_reserved_domain(domain: &str) -> bool {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || !normalized.contains('.') {
        return true;
    }

    const RESERVED_EXACT: [&str; 1] = ["localhost"];
    const RESERVED_SUFFIXES: [&str; 8] = [
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home.arpa",
        ".test",
        ".invalid",
        ".example",
    ];

    RESERVED_EXACT.contains(&normalized.as_str())
        || RESERVED_SUFFIXES
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
}

impl DnsResolverPort for NativeDnsResolver {
    fn query_records(
        &self,
        domain: &DomainName,
        record_type: DnsRecordType,
    ) -> Result<Vec<DnsRecord>, AppError> {
        if is_local_or_reserved_domain(domain.as_str()) {
            return Ok(Vec::new());
        }

        let mut last_error: Option<AppError> = None;

        for server in &self.upstream_resolvers {
            match execute_wire_query(server, domain.as_str(), record_type, self.query_timeout) {
                Ok(outcome) => {
                    return Ok(outcome.records);
                }
                Err(err) => {
                    last_error = Some(err);
                }
            }
        }

        // If all wire resolvers failed or timed out, return empty list gracefully
        // rather than failing the diagnostic engine completely
        if let Some(err) = last_error {
            tracing::debug!(
                domain = domain.as_str(),
                error = %err,
                "DNS wire queries returned no answer"
            );
        }

        Ok(Vec::new())
    }

    fn query_records_doh(
        &self,
        domain: &DomainName,
        record_type: DnsRecordType,
    ) -> Result<Vec<DnsRecord>, AppError> {
        if is_local_or_reserved_domain(domain.as_str()) {
            return Ok(Vec::new());
        }

        match execute_doh_query(domain.as_str(), record_type, Duration::from_millis(1500)) {
            Ok(records) => Ok(records),
            Err(err) => {
                tracing::debug!(
                    domain = domain.as_str(),
                    error = %err,
                    "DoH fallback query failed"
                );
                Ok(Vec::new())
            }
        }
    }

    fn resolve_system(&self, domain: &DomainName) -> Result<Vec<IpAddr>, AppError> {
        let domain_str = domain.as_str();
        // Use standard dummy port 80 to resolve host through OS getaddrinfo / ToSocketAddrs
        let addr_spec = format!("{domain_str}:80");

        match addr_spec.to_socket_addrs() {
            Ok(iter) => {
                let mut ips: Vec<IpAddr> = Vec::new();
                for sock_addr in iter {
                    let ip = sock_addr.ip();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                Ok(ips)
            }
            Err(_) => {
                // Host not found or unresolvable by OS resolver: return empty vector
                Ok(Vec::new())
            }
        }
    }
}
