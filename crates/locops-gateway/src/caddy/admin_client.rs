//! SSRF-safe loopback HTTP client for Caddy Admin API.
//!
//! Enforces strict localhost/127.0.0.1 connection boundaries to prevent Server-Side
//! Request Forgery (SSRF) and unexpected LAN/public network access (ADR-0019, ADR-0020).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;

use locops_core::domain::{AdminApiStatus, AppError, DomainError};

/// Default Caddy Admin API endpoint.
pub const DEFAULT_ADMIN_ENDPOINT: &str = "http://127.0.0.1:2019";
/// Default timeout for Admin API probe in milliseconds.
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 1500;
/// Maximum allowed timeout for Admin API requests in milliseconds.
pub const MAX_ADMIN_TIMEOUT_MS: u64 = 10_000;
/// Maximum response size read from Admin API (2 MiB) to guard against unbounded memory consumption.
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum error body excerpt retained in diagnostics.
const MAX_ERROR_BODY_CHARS: usize = 512;

use serde::{Deserialize, Serialize};

/// PKI Certificate Authority metadata returned from Caddy `/pki/ca/{ca_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaddyPkiCaResponse {
    pub id: String,
    pub name: String,
    pub root_common_name: String,
    #[serde(default)]
    pub intermediate_common_name: Option<String>,
    #[serde(default)]
    pub root_certificate: Option<String>,
    #[serde(default)]
    pub intermediate_certificate: Option<String>,
}

/// Abstract interface for querying Caddy Admin API.
pub trait CaddyAdminClientPort: std::fmt::Debug + Send + Sync {
    /// Probes the Admin API endpoint to determine live operational status.
    fn probe_admin_api(&self, endpoint: &str, timeout_ms: u64) -> AdminApiStatus;

    /// Reads active JSON configuration from `/config/`.
    fn get_active_config_json(
        &self,
        endpoint: &str,
        timeout_ms: u64,
    ) -> Result<Option<String>, AppError>;

    /// Loads candidate configuration into Caddy via POST `/load`.
    ///
    /// Accepts raw body payload (e.g. Caddyfile or JSON) and appropriate Content-Type
    /// (e.g. `text/caddyfile` or `application/json`).
    fn load_config(
        &self,
        endpoint: &str,
        body: &str,
        content_type: &str,
        timeout_ms: u64,
    ) -> Result<(), AppError>;

    /// Adapts a Caddyfile into canonical Caddy JSON via POST `/adapt`.
    fn adapt_caddyfile(
        &self,
        endpoint: &str,
        caddyfile: &str,
        timeout_ms: u64,
    ) -> Result<String, AppError>;

    /// Fetches PKI CA information from `/pki/ca/{ca_id}`.
    fn get_pki_ca(
        &self,
        endpoint: &str,
        ca_id: &str,
        timeout_ms: u64,
    ) -> Result<CaddyPkiCaResponse, AppError>;

    /// Fetches PKI CA certificate chain (PEM) from `/pki/ca/{ca_id}/certificates`.
    fn get_pki_ca_certificates(
        &self,
        endpoint: &str,
        ca_id: &str,
        timeout_ms: u64,
    ) -> Result<String, AppError>;
}

/// Loopback HTTP client implementing strict SSRF boundaries.
#[derive(Debug, Clone, Default)]
pub struct LoopbackCaddyAdminClient;

impl LoopbackCaddyAdminClient {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Validates that an endpoint strictly targets the local machine loopback interface.
    ///
    /// Allowed hosts: `127.0.0.1`, `localhost`, `::1`, `[::1]`.
    /// Returns the resolved loopback `SocketAddr` and the request path.
    pub fn parse_and_validate_loopback_endpoint(
        endpoint: &str,
    ) -> Result<(SocketAddr, String), DomainError> {
        let trimmed = endpoint.trim();
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::Validation(
                "Caddy Admin API endpoint contains invalid whitespace or control characters".into(),
            ));
        }

        if trimmed.starts_with("https://") {
            return Err(DomainError::Validation(
                "HTTPS scheme is not supported for loopback Caddy Admin API; use http://127.0.0.1:2019".into(),
            ));
        }

        let without_scheme = if let Some(stripped) = trimmed.strip_prefix("http://") {
            stripped
        } else if trimmed.contains("://") {
            return Err(DomainError::Validation(
                "unsupported scheme for Caddy Admin API endpoint; only http:// is permitted".into(),
            ));
        } else {
            trimmed
        };

        if without_scheme.contains('@') {
            return Err(DomainError::Validation(
                "Caddy Admin API endpoint must not contain userinfo (@)".into(),
            ));
        }

        let (host_port, path) = match without_scheme.split_once('/') {
            Some((hp, rest)) => (hp, format!("/{rest}")),
            None => (without_scheme, "/".to_string()),
        };

        if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::Validation(
                "Caddy Admin API path contains invalid whitespace or control characters".into(),
            ));
        }

        let (host, port) = if host_port.starts_with('[') {
            // IPv6 literal, e.g. [::1]:2019
            if let Some(close_bracket) = host_port.find(']') {
                let ipv6_str = &host_port[1..close_bracket];
                let remainder = &host_port[close_bracket + 1..];
                let port = if remainder.is_empty() {
                    2019
                } else if let Some(port_str) = remainder.strip_prefix(':') {
                    port_str
                        .parse::<u16>()
                        .map_err(|e| DomainError::Validation(format!("invalid port: {e}")))?
                } else {
                    return Err(DomainError::Validation(
                        "unexpected trailing characters after IPv6 bracket".into(),
                    ));
                };
                (ipv6_str, port)
            } else {
                return Err(DomainError::Validation("unclosed IPv6 bracket".into()));
            }
        } else if let Some((h, p)) = host_port.split_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|e| DomainError::Validation(format!("invalid port: {e}")))?;
            (h, port)
        } else {
            (host_port, 2019)
        };

        // Strict SSRF enforcement: only loopback hosts are permitted
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || host == "::1"
            || host == "[::1]";

        if !is_loopback {
            return Err(DomainError::Validation(format!(
                "Caddy Admin API endpoint '{endpoint}' rejected: host '{host}' is not a local loopback interface (SSRF defense)"
            )));
        }

        let addr = if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" {
            SocketAddr::from(([127, 0, 0, 1], port))
        } else {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
        };

        Ok((addr, path))
    }

    fn validate_header_token(val: &str, label: &str) -> Result<(), AppError> {
        if val.is_empty()
            || val
                .chars()
                .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
        {
            return Err(AppError::validation(format!(
                "invalid {label}: contains disallowed control characters"
            )));
        }
        Ok(())
    }

    fn validate_request_path(path: &str) -> Result<String, AppError> {
        if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(AppError::validation(
                "request path contains invalid whitespace or control characters",
            ));
        }
        if path.is_empty() || !path.starts_with('/') {
            Ok(format!("/{path}"))
        } else {
            Ok(path.to_string())
        }
    }

    fn read_http_response(
        stream: &mut TcpStream,
        addr: SocketAddr,
    ) -> Result<(u16, String), AppError> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buffer.len().saturating_add(n) > MAX_RESPONSE_BYTES {
                        return Err(AppError::io(format!(
                            "HTTP response from {addr} exceeded maximum allowed size ({MAX_RESPONSE_BYTES} bytes)"
                        )));
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(AppError::io(format!(
                        "timed out reading HTTP response from {addr}"
                    )));
                }
                Err(e) => return Err(AppError::io(format!("read error from {addr}: {e}"))),
            }
        }

        parse_http_response_bytes(&buffer)
    }

    /// Performs a synchronous raw HTTP/1.1 GET request over a loopback TCP stream.
    fn execute_get(
        &self,
        endpoint: &str,
        path_override: Option<&str>,
        timeout_ms: u64,
    ) -> Result<(u16, String), AppError> {
        let (addr, base_path) =
            Self::parse_and_validate_loopback_endpoint(endpoint).map_err(AppError::from)?;

        let request_path = path_override.unwrap_or(&base_path);
        let path = Self::validate_request_path(request_path)?;

        let timeout = Duration::from_millis(timeout_ms.clamp(50, MAX_ADMIN_TIMEOUT_MS));
        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| AppError::io(format!("failed to connect to loopback {addr}: {e}")))?;

        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| AppError::io(format!("failed to set read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| AppError::io(format!("failed to set write timeout: {e}")))?;

        let host_header = addr.to_string();
        let request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: LocOps-Admin-Client/0.1.0\r\n\
             Accept: application/json\r\n\
             Connection: close\r\n\
             \r\n"
        );

        stream
            .write_all(request.as_bytes())
            .map_err(|e| AppError::io(format!("failed to write request: {e}")))?;
        stream
            .flush()
            .map_err(|e| AppError::io(format!("failed to flush stream: {e}")))?;

        Self::read_http_response(&mut stream, addr)
    }

    /// Performs a synchronous raw HTTP/1.1 POST request over a loopback TCP stream.
    fn execute_post(
        &self,
        endpoint: &str,
        path_override: Option<&str>,
        body: &str,
        content_type: &str,
        timeout_ms: u64,
    ) -> Result<(u16, String), AppError> {
        let (addr, base_path) =
            Self::parse_and_validate_loopback_endpoint(endpoint).map_err(AppError::from)?;

        Self::validate_header_token(content_type, "Content-Type")?;
        let request_path = path_override.unwrap_or(&base_path);
        let path = Self::validate_request_path(request_path)?;

        let timeout = Duration::from_millis(timeout_ms.clamp(50, MAX_ADMIN_TIMEOUT_MS));
        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| AppError::io(format!("failed to connect to loopback {addr}: {e}")))?;

        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| AppError::io(format!("failed to set read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| AppError::io(format!("failed to set write timeout: {e}")))?;

        let host_header = addr.to_string();
        let body_bytes = body.as_bytes();
        let content_length = body_bytes.len();

        let request_header = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: LocOps-Admin-Client/0.1.0\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {content_length}\r\n\
             Connection: close\r\n\
             \r\n"
        );

        stream
            .write_all(request_header.as_bytes())
            .map_err(|e| AppError::io(format!("failed to write request header: {e}")))?;
        stream
            .write_all(body_bytes)
            .map_err(|e| AppError::io(format!("failed to write request body: {e}")))?;
        stream
            .flush()
            .map_err(|e| AppError::io(format!("failed to flush stream: {e}")))?;

        Self::read_http_response(&mut stream, addr)
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
fn decode_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    let mut pos = 0;

    while pos < raw_body.len() {
        let Some(rel_crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(AppError::io("incomplete chunk size line in HTTP response"));
        };
        let size_line = std::str::from_utf8(&raw_body[pos..pos + rel_crlf])
            .map_err(|e| AppError::io(format!("invalid UTF-8 in chunk size: {e}")))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|e| AppError::io(format!("invalid HTTP chunk size '{hex_size}': {e}")))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw_body.len() {
            return Err(AppError::io("truncated HTTP chunk payload"));
        }
        out.extend_from_slice(&raw_body[pos..pos + chunk_len]);
        pos += chunk_len;

        if raw_body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else {
            return Err(AppError::io("missing CRLF after HTTP chunk payload"));
        }
    }

    Ok(out)
}

/// Parses status code and body from raw HTTP/1.1 bytes, supporting chunked transfer encoding.
fn parse_http_response_bytes(raw: &[u8]) -> Result<(u16, String), AppError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AppError::io("incomplete or malformed HTTP response headers"))?;

    let header_bytes = &raw[..header_end];
    let body_bytes = &raw[header_end + 4..];

    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|e| AppError::io(format!("non-UTF8 HTTP response headers: {e}")))?;

    let mut lines = header_text.lines();
    let first_line = lines
        .next()
        .ok_or_else(|| AppError::io("missing HTTP status line".to_string()))?;

    let mut status_tokens = first_line.split_whitespace();
    let _version = status_tokens.next();
    let code_str = status_tokens
        .next()
        .ok_or_else(|| AppError::io(format!("invalid status line: {first_line}")))?;

    let status_code = code_str
        .parse::<u16>()
        .map_err(|e| AppError::io(format!("invalid HTTP status code '{code_str}': {e}")))?;

    let is_chunked = lines.any(|line| {
        if let Some((name, val)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    let decoded_body = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };

    Ok((
        status_code,
        String::from_utf8_lossy(&decoded_body).to_string(),
    ))
}

fn truncate_for_diagnostic(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.chars().count() <= MAX_ERROR_BODY_CHARS {
        trimmed.to_string()
    } else {
        let excerpt: String = trimmed.chars().take(MAX_ERROR_BODY_CHARS).collect();
        format!("{excerpt}…")
    }
}

fn validate_ca_id(ca_id: &str) -> Result<(), AppError> {
    if ca_id.is_empty()
        || ca_id.len() > 64
        || !ca_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::validation(format!(
            "invalid CA identifier '{ca_id}'"
        )));
    }
    Ok(())
}

impl CaddyAdminClientPort for LoopbackCaddyAdminClient {
    fn probe_admin_api(&self, endpoint: &str, timeout_ms: u64) -> AdminApiStatus {
        match self.execute_get(endpoint, Some("/config/"), timeout_ms) {
            Ok((200, _)) => AdminApiStatus::Reachable {
                endpoint: endpoint.to_string(),
            },
            Ok((status, body)) => AdminApiStatus::Unreachable {
                endpoint: endpoint.to_string(),
                reason: format!("HTTP {status}: {}", truncate_for_diagnostic(&body)),
            },
            Err(e) => AdminApiStatus::Unreachable {
                endpoint: endpoint.to_string(),
                reason: e.to_string(),
            },
        }
    }

    fn get_active_config_json(
        &self,
        endpoint: &str,
        timeout_ms: u64,
    ) -> Result<Option<String>, AppError> {
        let (status, body) = self.execute_get(endpoint, Some("/config/"), timeout_ms)?;
        if status == 200 {
            let trimmed = body.trim();
            if trimmed.is_empty() || trimmed == "null" || trimmed == "{}" {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        } else {
            Err(AppError::platform(format!(
                "admin API returned HTTP {status}: {}",
                body.trim()
            )))
        }
    }

    fn load_config(
        &self,
        endpoint: &str,
        body: &str,
        content_type: &str,
        timeout_ms: u64,
    ) -> Result<(), AppError> {
        let (status, resp_body) =
            self.execute_post(endpoint, Some("/load"), body, content_type, timeout_ms)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(AppError::gateway(format!(
                "Caddy Admin API rejected configuration (HTTP {status}): {resp_body}"
            )))
        }
    }

    fn adapt_caddyfile(
        &self,
        endpoint: &str,
        caddyfile: &str,
        timeout_ms: u64,
    ) -> Result<String, AppError> {
        let (status, resp_body) = self.execute_post(
            endpoint,
            Some("/adapt"),
            caddyfile,
            "text/caddyfile",
            timeout_ms,
        )?;
        if (200..300).contains(&status) {
            unwrap_adapt_json_payload(&resp_body)
        } else if status == 400 {
            Err(AppError::validation(format!(
                "Caddyfile syntax error during /adapt: {}",
                resp_body.trim()
            )))
        } else {
            Err(AppError::gateway(format!(
                "Caddy Admin API /adapt failed (HTTP {status}): {}",
                resp_body.trim()
            )))
        }
    }

    fn get_pki_ca(
        &self,
        endpoint: &str,
        ca_id: &str,
        timeout_ms: u64,
    ) -> Result<CaddyPkiCaResponse, AppError> {
        validate_ca_id(ca_id)?;
        let path = format!("/pki/ca/{ca_id}");
        let (status, body) = self.execute_get(endpoint, Some(&path), timeout_ms)?;
        if status != 200 {
            return Err(AppError::gateway(format!(
                "failed to get PKI CA '{ca_id}': HTTP {status}: {body}"
            )));
        }
        serde_json::from_str(&body).map_err(|e| {
            AppError::gateway(format!("invalid JSON in /pki/ca/{ca_id} response: {e}"))
        })
    }

    fn get_pki_ca_certificates(
        &self,
        endpoint: &str,
        ca_id: &str,
        timeout_ms: u64,
    ) -> Result<String, AppError> {
        validate_ca_id(ca_id)?;
        let path = format!("/pki/ca/{ca_id}/certificates");
        let (status, body) = self.execute_get(endpoint, Some(&path), timeout_ms)?;
        if status != 200 {
            return Err(AppError::gateway(format!(
                "failed to get PKI CA certificates for '{ca_id}': HTTP {status}: {body}"
            )));
        }
        Ok(body)
    }
}

/// Unwraps Caddy's `POST /adapt` envelope (`{ "result": <config>, "warnings": [...] }`) when present.
pub(crate) fn unwrap_adapt_json_payload(resp_body: &str) -> Result<String, AppError> {
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(resp_body) {
        let target = parsed
            .as_object()
            .and_then(|obj| obj.get("result"))
            .filter(|v| !v.is_null())
            .unwrap_or(&parsed);
        serde_json::to_string_pretty(target)
            .map_err(|e| AppError::internal(format!("Failed formatting JSON: {e}")))
    } else {
        Ok(resp_body.to_string())
    }
}

/// In-memory mock Caddy Admin client for unit testing.
#[derive(Debug, Clone)]
pub struct MockCaddyAdminClient {
    pub probe_status: AdminApiStatus,
    pub config_json: Option<String>,
    pub should_fail_load: bool,
    pub loaded_configs: Arc<RwLock<Vec<(String, String)>>>,
}

impl MockCaddyAdminClient {
    #[must_use]
    pub fn reachable(config_json: Option<&str>) -> Self {
        Self {
            probe_status: AdminApiStatus::Reachable {
                endpoint: DEFAULT_ADMIN_ENDPOINT.to_string(),
            },
            config_json: config_json.map(|s| s.to_string()),
            should_fail_load: false,
            loaded_configs: Arc::new(RwLock::new(Vec::new())),
        }
    }

    #[must_use]
    pub fn unreachable(reason: &str) -> Self {
        Self {
            probe_status: AdminApiStatus::Unreachable {
                endpoint: DEFAULT_ADMIN_ENDPOINT.to_string(),
                reason: reason.to_string(),
            },
            config_json: None,
            should_fail_load: true,
            loaded_configs: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Configures mock to fail configuration loads.
    pub fn set_should_fail_load(&mut self, fail: bool) {
        self.should_fail_load = fail;
    }

    /// Returns list of (body, content_type) loaded into this mock.
    pub fn get_loaded_configs(&self) -> Vec<(String, String)> {
        self.loaded_configs.read().clone()
    }
}

impl CaddyAdminClientPort for MockCaddyAdminClient {
    fn probe_admin_api(&self, _endpoint: &str, _timeout_ms: u64) -> AdminApiStatus {
        self.probe_status.clone()
    }

    fn get_active_config_json(
        &self,
        _endpoint: &str,
        _timeout_ms: u64,
    ) -> Result<Option<String>, AppError> {
        match &self.probe_status {
            AdminApiStatus::Reachable { .. } => Ok(self.config_json.clone()),
            AdminApiStatus::Unreachable { reason, .. } => Err(AppError::platform(format!(
                "admin API unreachable: {reason}"
            ))),
            AdminApiStatus::Disabled => Err(AppError::platform("admin API disabled".to_string())),
            AdminApiStatus::Unknown => {
                Err(AppError::platform("admin API status unknown".to_string()))
            }
        }
    }

    fn load_config(
        &self,
        _endpoint: &str,
        body: &str,
        content_type: &str,
        _timeout_ms: u64,
    ) -> Result<(), AppError> {
        if self.should_fail_load {
            return Err(AppError::gateway(
                "simulated Admin API rejection on /load".to_string(),
            ));
        }

        self.loaded_configs
            .write()
            .push((body.to_string(), content_type.to_string()));
        Ok(())
    }

    fn adapt_caddyfile(
        &self,
        _endpoint: &str,
        _caddyfile: &str,
        _timeout_ms: u64,
    ) -> Result<String, AppError> {
        match &self.probe_status {
            AdminApiStatus::Reachable { .. } => {
                if let Some(ref cfg) = self.config_json {
                    Ok(cfg.clone())
                } else {
                    Err(AppError::platform(
                        "mock admin API has no configured adapt JSON".to_string(),
                    ))
                }
            }
            AdminApiStatus::Unreachable { reason, .. } => Err(AppError::platform(format!(
                "admin API unreachable: {reason}"
            ))),
            AdminApiStatus::Disabled => Err(AppError::platform("admin API disabled".to_string())),
            AdminApiStatus::Unknown => {
                Err(AppError::platform("admin API status unknown".to_string()))
            }
        }
    }

    fn get_pki_ca(
        &self,
        _endpoint: &str,
        ca_id: &str,
        _timeout_ms: u64,
    ) -> Result<CaddyPkiCaResponse, AppError> {
        Ok(CaddyPkiCaResponse {
            id: ca_id.to_string(),
            name: "Caddy Local Authority".to_string(),
            root_common_name: "Caddy Local Authority - 2026 ECC Root".to_string(),
            intermediate_common_name: Some("Caddy Local Authority - ECC Intermediate".to_string()),
            root_certificate: Some(
                "-----BEGIN CERTIFICATE-----\nMockRootCert\n-----END CERTIFICATE-----".to_string(),
            ),
            intermediate_certificate: None,
        })
    }

    fn get_pki_ca_certificates(
        &self,
        _endpoint: &str,
        _ca_id: &str,
        _timeout_ms: u64,
    ) -> Result<String, AppError> {
        Ok("-----BEGIN CERTIFICATE-----\nMockRootCert\n-----END CERTIFICATE-----".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_endpoint_validation_valid() {
        let (addr, path) = LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint(
            "http://127.0.0.1:2019/config/",
        )
        .expect("valid loopback");
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 2019)));
        assert_eq!(path, "/config/");

        let (addr2, _) =
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint("localhost:2019")
                .expect("valid localhost");
        assert_eq!(addr2, SocketAddr::from(([127, 0, 0, 1], 2019)));

        let (addr3, _) =
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint("http://[::1]:2019")
                .expect("valid ipv6 loopback");
        assert_eq!(addr3, SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 2019)));
    }

    #[test]
    fn test_loopback_endpoint_rejects_ssrf_attacks() {
        let err1 = LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint(
            "http://192.168.1.100:2019",
        )
        .unwrap_err();
        assert!(matches!(err1, DomainError::Validation(_)));

        let err2 = LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint(
            "http://example.com:2019",
        )
        .unwrap_err();
        assert!(matches!(err2, DomainError::Validation(_)));

        let err3 =
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint("http://10.0.0.1:2019")
                .unwrap_err();
        assert!(matches!(err3, DomainError::Validation(_)));
    }

    #[test]
    fn test_mock_client_behavior() {
        let mock = MockCaddyAdminClient::reachable(Some("{\"apps\":{}}"));
        let status = mock.probe_admin_api("http://127.0.0.1:2019", 100);
        assert!(matches!(status, AdminApiStatus::Reachable { .. }));

        let cfg = mock
            .get_active_config_json("http://127.0.0.1:2019", 100)
            .expect("cfg");
        assert_eq!(cfg.as_deref(), Some("{\"apps\":{}}"));

        // Test load_config on mock
        mock.load_config(
            "http://127.0.0.1:2019",
            ":80 { respond ok }",
            "text/caddyfile",
            100,
        )
        .expect("load success");
        let loaded = mock.get_loaded_configs();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, ":80 { respond ok }");
        assert_eq!(loaded[0].1, "text/caddyfile");
    }

    #[test]
    fn test_chunked_http_parsing_valid_and_malformed() {
        let raw_valid = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (code, body) = parse_http_response_bytes(raw_valid).expect("valid chunked response");
        assert_eq!(code, 200);
        assert_eq!(body, "hello world");

        let truncated = b"5\r\nhel";
        assert!(decode_chunked_body(truncated).is_err());

        let missing_crlf = b"5\r\nhelloXX0\r\n\r\n";
        assert!(decode_chunked_body(missing_crlf).is_err());
    }

    #[test]
    fn test_admin_client_security_guards() {
        assert!(
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint(
                "https://127.0.0.1:2019"
            )
            .is_err()
        );
        assert!(
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint(
                "http://admin@127.0.0.1:2019"
            )
            .is_err()
        );
        assert!(LoopbackCaddyAdminClient::validate_header_token(
            "application/json\r\nX-Injected: evil",
            "Content-Type"
        )
        .is_err());
        assert!(
            LoopbackCaddyAdminClient::validate_request_path("/load HTTP/1.1\r\nHost: evil")
                .is_err()
        );
        assert!(validate_ca_id("../etc/passwd").is_err());
        assert!(validate_ca_id("local").is_ok());
    }

    #[test]
    fn test_unwrap_adapt_json_payload() {
        let wrapped = r#"{"result":{"apps":{"http":{"servers":{}}}},"warnings":[]}"#;
        let unwrapped = unwrap_adapt_json_payload(wrapped).expect("unwrap /adapt envelope");
        let parsed: serde_json::Value = serde_json::from_str(&unwrapped).expect("valid json");
        assert!(parsed.get("apps").is_some());
        assert!(parsed.get("result").is_none());

        let direct = r#"{"apps":{"http":{"servers":{}}}}"#;
        let direct_out = unwrap_adapt_json_payload(direct).expect("direct json preserved");
        let parsed_direct: serde_json::Value =
            serde_json::from_str(&direct_out).expect("valid direct json");
        assert!(parsed_direct.get("apps").is_some());
    }

    #[test]
    fn test_admin_client_rejects_malformed_ipv6_suffix_and_oversized_response() {
        assert!(
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint("http://[::1]foo:2019")
                .is_err()
        );
        assert!(
            LoopbackCaddyAdminClient::parse_and_validate_loopback_endpoint("http://[::1]:2019")
                .is_ok()
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n");
                let chunk = vec![b'A'; 65536];
                for _ in 0..48 {
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                }
            }
        });

        let client = LoopbackCaddyAdminClient::new();
        let err = client
            .get_active_config_json(&format!("http://127.0.0.1:{port}"), 2000)
            .expect_err("oversized Admin API response must error instead of silent truncation");
        assert!(err.to_string().contains("exceeded maximum allowed size"));
        let _ = handle.join();
    }
}
