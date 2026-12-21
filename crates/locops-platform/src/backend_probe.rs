//! Upstream backend reachability probe using bounded local TCP socket connection tests.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use locops_core::domain::{BackendProbeResult, UpstreamTarget};

/// Default TCP connection timeout in milliseconds when probing upstream services.
pub const DEFAULT_BACKEND_PROBE_TIMEOUT_MS: u64 = 1500;

/// Maximum permitted TCP connection timeout in milliseconds for backend probes.
pub const MAX_BACKEND_PROBE_TIMEOUT_MS: u64 = 5_000;

/// Maximum resolved IP addresses attempted per hostname probe.
const MAX_RESOLVED_ADDRS: usize = 4;

fn is_allowed_backend_probe_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };

    match canonical {
        IpAddr::V4(v4) => {
            !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && (v4.is_loopback() || v4.is_private())
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if is_link_local {
                return false;
            }
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            v6.is_loopback() || is_ula
        }
    }
}

fn is_allowed_local_probe_hostname(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "localhost" {
        return true;
    }
    if !trimmed.contains('.') {
        return true;
    }
    trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".home.arpa")
}

/// Probes an upstream host and port to determine if a local/private service is actively listening.
///
/// Enforces local/loopback/RFC1918 SSRF boundaries and a 5s maximum timeout cap.
/// Executes an unprivileged socket connect attempt using `TcpStream::connect_timeout`.
/// Returns immediately upon connection with measured latency, or with a diagnostic message on failure.
#[must_use]
pub fn probe_upstream_target(host: &str, port: u16, timeout_ms: u64) -> BackendProbeResult {
    let clean_host = host.trim();
    let normalized_host =
        if clean_host.is_empty() || clean_host == "localhost" || clean_host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            clean_host
        };

    let target = match UpstreamTarget::new(normalized_host, port) {
        Ok(t) => t,
        Err(e) => {
            let fallback_port = if port == 0 { 80 } else { port };
            let fallback_target = UpstreamTarget::new("127.0.0.1", fallback_port)
                .unwrap_or_else(|_| UpstreamTarget::parse("127.0.0.1:80").unwrap());
            return BackendProbeResult {
                target: fallback_target,
                is_reachable: false,
                latency_ms: None,
                message: format!("Invalid upstream target format: {e}"),
            };
        }
    };

    let clean_ip_str = target
        .host()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| target.host());

    let socket_addrs: Vec<SocketAddr> = if let Ok(ip) = clean_ip_str.parse::<IpAddr>() {
        if !is_allowed_backend_probe_ip(ip) {
            return BackendProbeResult {
                target,
                is_reachable: false,
                latency_ms: None,
                message: format!("Refusing to probe non-local or restricted IP address '{ip}'"),
            };
        }
        vec![SocketAddr::new(ip, target.port())]
    } else {
        if !is_allowed_local_probe_hostname(target.host()) {
            return BackendProbeResult {
                target,
                is_reachable: false,
                latency_ms: None,
                message: format!(
                    "Refusing to resolve external hostname '{}' in backend probe",
                    clean_host
                ),
            };
        }
        let addr_str = format!("{}:{}", target.host(), target.port());
        match addr_str.to_socket_addrs() {
            Ok(iter) => iter
                .filter(|addr| is_allowed_backend_probe_ip(addr.ip()))
                .take(MAX_RESOLVED_ADDRS)
                .collect(),
            Err(e) => {
                return BackendProbeResult {
                    target,
                    is_reachable: false,
                    latency_ms: None,
                    message: format!("Cannot resolve host '{}': {e}", clean_host),
                };
            }
        }
    };

    if socket_addrs.is_empty() {
        return BackendProbeResult {
            target,
            is_reachable: false,
            latency_ms: None,
            message: format!(
                "No permitted local/private IP addresses found for host '{}'",
                clean_host
            ),
        };
    }

    let total_budget = Duration::from_millis(timeout_ms.clamp(50, MAX_BACKEND_PROBE_TIMEOUT_MS));
    let start = Instant::now();

    for addr in socket_addrs {
        let remaining = total_budget.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let elapsed = start.elapsed().as_millis() as u64;
                drop(stream);
                return BackendProbeResult {
                    target,
                    is_reachable: true,
                    latency_ms: Some(elapsed),
                    message: format!("Upstream target is online and responding ({elapsed}ms)"),
                };
            }
            Err(e) => {
                tracing::debug!(addr = %addr, error = %e, "TCP probe attempt failed");
            }
        }
    }

    let total_elapsed = start.elapsed().as_millis() as u64;
    BackendProbeResult {
        target,
        is_reachable: false,
        latency_ms: None,
        message: format!(
            "Connection refused or timed out after {total_elapsed}ms (target is not accepting connections)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn test_probe_reachable_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let local_port = listener.local_addr().expect("local addr").port();

        let result = probe_upstream_target("127.0.0.1", local_port, 1000);
        assert!(result.is_reachable);
        assert!(result.latency_ms.is_some());
        assert!(result.message.contains("online and responding"));
    }

    #[test]
    fn test_probe_offline_target() {
        // Find a port and drop listener immediately so nothing is listening
        let local_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
            listener.local_addr().expect("local addr").port()
        };

        let result = probe_upstream_target("127.0.0.1", local_port, 200);
        assert!(!result.is_reachable);
        assert!(result.latency_ms.is_none());
    }

    #[test]
    fn test_probe_invalid_target() {
        let result = probe_upstream_target("invalid host with spaces", 0, 200);
        assert!(!result.is_reachable);
        assert!(result.latency_ms.is_none());
    }

    #[test]
    fn test_probe_blocks_non_local_and_restricted_targets_and_clamps_timeout() {
        for blocked in [
            "169.254.169.254",
            "8.8.8.8",
            "1.1.1.1",
            "[::]",
            "[fe80::1]",
            "[::ffff:169.254.169.254]",
            "metadata.google.internal.example.com",
        ] {
            let res = probe_upstream_target(blocked, 80, 999_999_999);
            assert!(
                !res.is_reachable,
                "expected '{blocked}' to be blocked by SSRF guard"
            );
            assert!(
                res.message.contains("Refusing to"),
                "expected refusal message for '{blocked}', got '{}'",
                res.message
            );
        }

        // Verify RFC1918 & loopback helpers
        assert!(is_allowed_backend_probe_ip("127.0.0.1".parse().unwrap()));
        assert!(is_allowed_backend_probe_ip("10.0.0.5".parse().unwrap()));
        assert!(is_allowed_backend_probe_ip("192.168.1.50".parse().unwrap()));
        assert!(is_allowed_backend_probe_ip("::1".parse().unwrap()));
        assert!(!is_allowed_backend_probe_ip(
            "169.254.169.254".parse().unwrap()
        ));
    }
}
