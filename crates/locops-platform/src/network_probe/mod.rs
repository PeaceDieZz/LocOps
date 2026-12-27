//! Loopback-safe TCP, HTTP, and `rustls` TLS diagnostic probes (LOC-0060).
//!
//! Security boundaries:
//! - HTTP and TLS probes ONLY connect to loopback addresses (`127.0.0.1`, `::1`, `localhost`)
//!   to prevent SSRF while diagnosing local Gateway listeners.
//! - Host headers and SNI names reject whitespace, CR/LF, NUL, and control characters.
//! - Response header capture uses strict allowlisting (`Server`, `Location`, `Content-Type`,
//!   `Via`, `Strict-Transport-Security`, `Alt-Svc`) and a 16 KiB read cap.

mod probe;
mod tls;

#[cfg(test)]
mod tests;

pub use probe::{
    is_loopback_tcp_listening, probe_loopback_tls_leaf_der, NativeNetworkProbeAdapter,
};
pub use tls::verify_cert_chain_os_trusted;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use locops_core::domain::AppError;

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

pub(super) fn sha256_colon_hex(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(super) fn connect_loopback_tcp(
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

pub(super) struct ParsedHttpHead {
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    server_header: Option<String>,
    redirect_location: Option<String>,
    via_gateway: bool,
}

pub(super) fn read_http_head_response<S: Read + Write>(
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
