//! Caddy configuration management, inspection, lossless import, dry-run validation, and rollback (ADR-0022).
//!
//! Enforces:
//! - Pure domain representation (`Route`, `DomainName`, `UpstreamTarget`, `TlsMode`).
//! - Lossless preservation of unmanaged/custom directives on external import.
//! - Pre-flight dry-run validation (structural + bounded process execution of `caddy validate`).
//! - Snapshot history with instant automated rollback on apply or verification failure.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

pub use locops_core::domain::config_history::redact_preserved_directive;
use locops_core::domain::config_history::{
    redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers,
    redact_route_sensitive_headers,
};
use locops_core::domain::{
    AppError, CaddyConfigImportPreview, CaddyConfigInspection, CaddyConfigSourceFormat,
    ConfigDiagnostic, DiagnosticSeverity, DomainError, DomainName, GatewayConfigSnapshot,
    GatewayManagementMode, HeaderDirection, HeaderRule, ProjectId, RollbackOutcome, Route,
    RouteStatus, TlsMode, UpstreamTarget,
};
use locops_core::ports::{ApplyOutcome, ValidationOutcome};

use crate::caddy::admin_client::{CaddyAdminClientPort, DEFAULT_ADMIN_ENDPOINT};
use crate::caddy::{run_command_with_timeout, DEFAULT_CADDY_CLI_TIMEOUT};

/// In-memory PEM certificate + private key pair delivered to Caddy via `tls.certificates.load_pem`.
/// Zeroizes the private key buffer on drop and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomTlsPemPair {
    pub cert_pem: String,
    pub key_pem: String,
}

impl fmt::Debug for CustomTlsPemPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomTlsPemPair")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CustomTlsPemPair {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

/// Redacts any inline private keys under `apps.tls.certificates.load_pem[*].key`
/// and sensitive HTTP headers before Caddy JSON is exposed through `inspect`, logs, or UI previews.
#[must_use]
pub fn redact_caddy_json_secrets(raw_json: &str) -> String {
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return raw_json.to_string();
    };
    let mut modified = false;
    if let Some(load_pem) = root
        .get_mut("apps")
        .and_then(|v| v.get_mut("tls"))
        .and_then(|v| v.get_mut("certificates"))
        .and_then(|v| v.get_mut("load_pem"))
        .and_then(|v| v.as_array_mut())
    {
        for entry in load_pem {
            if let Some(obj) = entry.as_object_mut() {
                if obj.contains_key("key") {
                    obj.insert(
                        "key".to_string(),
                        serde_json::Value::String("[REDACTED]".to_string()),
                    );
                    modified = true;
                }
            }
        }
    }
    if redact_caddy_json_http_headers(&mut root) {
        modified = true;
    }
    if modified {
        serde_json::to_string_pretty(&root).unwrap_or_else(|_| raw_json.to_string())
    } else {
        raw_json.to_string()
    }
}

/// Validates whether a Caddy `admin.listen` address is strictly loopback-bound (`127.0.0.1:<port>`,
/// `[::1]:<port>`, or `localhost:<port>` with a non-zero port).
#[must_use]
pub fn is_safe_loopback_admin_listen(listen: &str) -> bool {
    let trimmed = listen.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('{')
        || trimmed.contains('}')
        || trimmed.starts_with("unix/")
    {
        return false;
    }

    let port_str = if let Some(rest) = trimmed.strip_prefix("127.0.0.1:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("[::1]:") {
        rest
    } else if trimmed.len() > "localhost:".len()
        && trimmed[.."localhost:".len()].eq_ignore_ascii_case("localhost:")
    {
        &trimmed["localhost:".len()..]
    } else {
        return false;
    };

    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

/// Validates that any explicit `admin` listen address configured in Caddy JSON or Caddyfile
/// strictly binds to loopback (`127.0.0.1`, `::1`, or `localhost`) or is explicitly disabled (`admin off`).
pub fn validate_caddy_admin_listen_policy(
    raw_content: &str,
    format: CaddyConfigSourceFormat,
) -> Result<(), AppError> {
    match format {
        CaddyConfigSourceFormat::Json => {
            let root: serde_json::Value = serde_json::from_str(raw_content.trim())
                .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
            if let Some(admin_val) = root.get("admin") {
                if let Some(listen_val) = admin_val.get("listen") {
                    match listen_val.as_str() {
                        Some(listen) if is_safe_loopback_admin_listen(listen) => {}
                        Some(listen) => {
                            return Err(AppError::validation(format!(
                                "Caddy Admin API endpoint '{listen}' violates LocOps loopback-only policy (must be 127.0.0.1:<port>, [::1]:<port>, or localhost:<port>)"
                            )));
                        }
                        None if !listen_val.is_null() => {
                            return Err(AppError::validation(
                                "Caddy JSON 'admin.listen' must be a loopback address string",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Ok(())
        }
        CaddyConfigSourceFormat::Caddyfile => {
            let lines: Vec<&str> = raw_content.lines().collect();
            let mut first_code_idx: Option<usize> = None;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                first_code_idx = Some(idx);
                break;
            }
            let Some(start_idx) = first_code_idx else {
                return Ok(());
            };
            if lines[start_idx].trim() != "{" {
                return Ok(());
            }

            for line in lines.iter().skip(start_idx + 1) {
                let no_comment = line.split('#').next().unwrap_or("").trim();
                if no_comment.is_empty() {
                    continue;
                }
                if no_comment == "}" {
                    break;
                }
                let words: Vec<&str> = no_comment.split_whitespace().collect();
                if words.first().copied() == Some("admin") {
                    let arg = words.get(1).copied().unwrap_or("");
                    if words.len() != 2 || (arg != "off" && !is_safe_loopback_admin_listen(arg)) {
                        return Err(AppError::validation(format!(
                            "Caddy Admin API directive '{no_comment}' violates LocOps loopback-only policy (must be 'admin off' or loopback host:port)"
                        )));
                    }
                }
            }
            Ok(())
        }
    }
}

/// RAII temporary configuration file for CLI probes (`caddy validate` / `caddy adapt`).
/// Creates the file exclusively (`create_new`, Unix `0o600` inside a `0o700` per-uid dir)
/// and zeroes its bytes before removal on `Drop`.
struct PrivateTempConfigFile {
    path: PathBuf,
    len: usize,
    #[cfg(unix)]
    _private_dir: Option<PathBuf>,
}

impl PrivateTempConfigFile {
    fn create(prefix: &str, ext: &str, contents: &[u8]) -> std::io::Result<Self> {
        #[cfg(unix)]
        let (dir, priv_dir) = {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
            // Obtain effective uid via std::env/proc fallback without unsafe FFI, or /proc/self status
            let uid = fs::symlink_metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(0);
            let priv_dir = std::env::temp_dir().join(format!("locops-priv-{uid}"));
            match fs::symlink_metadata(&priv_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "Unsafe symlink in private temp directory",
                        ));
                    }
                    let _ = fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder.create(&priv_dir)?;
                }
                Err(e) => return Err(e),
            }
            (priv_dir.clone(), Some(priv_dir))
        };
        #[cfg(not(unix))]
        let dir = std::env::temp_dir();

        let path = dir.join(format!("{prefix}-{}.{ext}", Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(contents)?;
        file.flush()?;
        drop(file);

        Ok(Self {
            path,
            len: contents.len(),
            #[cfg(unix)]
            _private_dir: priv_dir,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempConfigFile {
    fn drop(&mut self) {
        if self.len > 0 {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
                let zeros = vec![0u8; self.len.min(1024 * 1024)];
                let _ = f.write_all(&zeros);
                let _ = f.flush();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn tokenize_caddyfile_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch == '#' && !in_quotes && cur.is_empty() {
            break;
        }
        if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Maximum accepted external configuration import payload size (1 MiB).
pub const MAX_CONFIG_IMPORT_BYTES: usize = 1024 * 1024;
/// Maximum JSON subroute nesting depth allowed during Caddy JSON parsing.
const MAX_JSON_SUBROUTE_DEPTH: usize = 16;

/// Parser for Caddyfiles and JSON configurations.
#[derive(Debug, Default)]
pub struct CaddyConfigParser;

impl CaddyConfigParser {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Parses raw Caddyfile text into discovered routes, preserved directives, and diagnostics.
    pub fn parse_caddyfile(
        &self,
        content: &str,
    ) -> (Vec<Route>, Vec<String>, Vec<ConfigDiagnostic>) {
        let mut routes = Vec::new();
        let mut preserved_directives = Vec::new();
        let mut diagnostics = Vec::new();

        let mut current_domains: Vec<String> = Vec::new();
        let mut current_upstream: Option<String> = None;
        let mut current_tls_mode: TlsMode = TlsMode::Auto;
        let mut current_headers: Vec<HeaderRule> = Vec::new();
        let mut in_block = false;
        let mut block_depth: usize = 0;
        let mut reverse_proxy_depth: Option<usize> = None;
        let mut is_global_block = false;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line_number = (line_idx + 1) as u32;
            let trimmed = raw_line.trim();

            // Skip empty lines and full-line comments
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }

            if !in_block {
                if trimmed == "{" {
                    // Global options block
                    in_block = true;
                    is_global_block = true;
                    block_depth = 1;
                    reverse_proxy_depth = None;
                    continue;
                }

                if let Some(rest) = trimmed.strip_suffix('{') {
                    let header = rest.trim();
                    if header.is_empty() {
                        in_block = true;
                        is_global_block = true;
                        block_depth = 1;
                    } else {
                        in_block = true;
                        is_global_block = false;
                        block_depth = 1;
                        current_domains = header
                            .split_whitespace()
                            .map(|s| s.trim().trim_end_matches(',').to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        current_upstream = None;
                        current_tls_mode = TlsMode::Auto;
                        current_headers.clear();
                    }
                    reverse_proxy_depth = None;
                } else if trimmed.contains("reverse_proxy") {
                    // One-line syntax: domain.com reverse_proxy 127.0.0.1:3000
                    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
                    if tokens.len() >= 3 && tokens[1] == "reverse_proxy" {
                        let domain_token = tokens[0];
                        let upstream_token = tokens[2];
                        self.push_route_with_headers(
                            domain_token,
                            upstream_token,
                            TlsMode::Auto,
                            Vec::new(),
                            line_number,
                            &mut routes,
                            &mut diagnostics,
                        );
                    } else {
                        preserved_directives.push(trimmed.to_string());
                    }
                } else {
                    preserved_directives.push(trimmed.to_string());
                }
            } else {
                // Inside block
                let open_braces = trimmed.chars().filter(|&c| c == '{').count();
                let close_braces = trimmed.chars().filter(|&c| c == '}').count();

                if block_depth + open_braces >= close_braces {
                    block_depth = block_depth + open_braces - close_braces;
                } else {
                    block_depth = 0;
                }

                if block_depth == 0 {
                    // Block completed
                    if !is_global_block {
                        if let Some(ref upstream) = current_upstream {
                            for domain in &current_domains {
                                self.push_route_with_headers(
                                    domain,
                                    upstream,
                                    current_tls_mode,
                                    current_headers.clone(),
                                    line_number,
                                    &mut routes,
                                    &mut diagnostics,
                                );
                            }
                        } else if !current_domains.is_empty() {
                            diagnostics.push(ConfigDiagnostic {
                                severity: DiagnosticSeverity::Info,
                                message: format!(
                                    "Site block '{}' does not declare a reverse_proxy upstream; preserved as external directives",
                                    current_domains.join(", ")
                                ),
                                line: Some(line_number),
                                directive: Some(current_domains.join(", ")),
                            });
                        }
                    }

                    in_block = false;
                    is_global_block = false;
                    reverse_proxy_depth = None;
                    current_domains.clear();
                    current_upstream = None;
                    current_headers.clear();
                    continue;
                }

                if is_global_block {
                    preserved_directives.push(format!("@global: {trimmed}"));
                    continue;
                }

                if let Some(rp_depth) = reverse_proxy_depth {
                    if block_depth < rp_depth {
                        // Closing brace `}` of the `reverse_proxy { ... }` block itself
                        reverse_proxy_depth = None;
                        continue;
                    }
                    if block_depth == rp_depth {
                        let words = tokenize_caddyfile_words(trimmed);
                        if let Some(first) = words.first() {
                            if first == "header_up" && words.len() >= 3 {
                                current_headers.push(HeaderRule::new(
                                    words[1].clone(),
                                    words[2].clone(),
                                    HeaderDirection::Request,
                                ));
                                continue;
                            }
                            if first == "header_down" && words.len() >= 3 {
                                current_headers.push(HeaderRule::new(
                                    words[1].clone(),
                                    words[2].clone(),
                                    HeaderDirection::Response,
                                ));
                                continue;
                            }
                        }
                    }
                    // Skip lone closing/opening braces from nested sub-blocks inside reverse_proxy
                    if trimmed != "}" && trimmed != "{" {
                        let site_label = current_domains.first().map(String::as_str).unwrap_or("*");
                        preserved_directives.push(format!("@site({site_label}): {trimmed}"));
                    }
                    continue;
                }

                // Parse site block directives
                if trimmed.starts_with("reverse_proxy") {
                    let tokens = tokenize_caddyfile_words(trimmed);
                    if tokens.len() >= 2 {
                        let target = tokens[1].trim_end_matches('{').trim();
                        if !target.is_empty() {
                            current_upstream = Some(target.to_string());
                        }
                    }
                    if open_braces > close_braces && block_depth >= 2 {
                        reverse_proxy_depth = Some(block_depth);
                    }
                } else if trimmed.starts_with("tls") {
                    let tokens = tokenize_caddyfile_words(trimmed);
                    if tokens.len() >= 2 {
                        match tokens[1].as_str() {
                            "off" => current_tls_mode = TlsMode::Disabled,
                            "internal" => current_tls_mode = TlsMode::InternalCa,
                            _ => {
                                current_tls_mode = TlsMode::CustomCert;
                            }
                        }
                    }
                } else if trimmed != "}" {
                    // Unmanaged external directive within site block: keep site scope
                    let site_label = current_domains.first().map(String::as_str).unwrap_or("*");
                    preserved_directives.push(format!("@site({site_label}): {trimmed}"));
                }
            }
        }

        (routes, preserved_directives, diagnostics)
    }

    /// Parses Caddy JSON configuration into discovered routes and unmanaged directives.
    pub fn parse_caddy_json(
        &self,
        json_content: &str,
    ) -> (Vec<Route>, Vec<String>, Vec<ConfigDiagnostic>) {
        let mut routes = Vec::new();
        let mut preserved_directives = Vec::new();
        let mut diagnostics = Vec::new();

        if json_content.len() > MAX_CONFIG_IMPORT_BYTES {
            diagnostics.push(ConfigDiagnostic {
                severity: DiagnosticSeverity::Error,
                message: format!(
                    "Caddy JSON configuration exceeds maximum size of {} bytes",
                    MAX_CONFIG_IMPORT_BYTES
                ),
                line: None,
                directive: None,
            });
            return (routes, preserved_directives, diagnostics);
        }

        let root: serde_json::Value = match serde_json::from_str(json_content) {
            Ok(v) => v,
            Err(e) => {
                diagnostics.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: format!("Malformed JSON configuration: {e}"),
                    line: None,
                    directive: None,
                });
                return (routes, preserved_directives, diagnostics);
            }
        };

        let mut internal_tls_hosts: HashSet<String> = HashSet::new();
        let mut global_internal_tls = false;
        let mut load_files_certs: Vec<String> = Vec::new();
        let mut has_load_pem = false;

        if let Some(tls_obj) = root
            .get("apps")
            .and_then(|a| a.get("tls"))
            .and_then(|t| t.as_object())
        {
            if let Some(certs_obj) = tls_obj.get("certificates").and_then(|c| c.as_object()) {
                if let Some(load_files) = certs_obj.get("load_files").and_then(|v| v.as_array()) {
                    for item in load_files {
                        if let Some(cert_path) = item.get("certificate").and_then(|c| c.as_str()) {
                            load_files_certs.push(cert_path.to_ascii_lowercase());
                        }
                    }
                }
                if let Some(load_pem) = certs_obj.get("load_pem").and_then(|v| v.as_array()) {
                    has_load_pem = !load_pem.is_empty();
                }
            }
            if let Some(policies) = tls_obj
                .get("automation")
                .and_then(|a| a.get("policies"))
                .and_then(|p| p.as_array())
            {
                for policy in policies {
                    let has_internal = policy
                        .get("issuers")
                        .and_then(|i| i.as_array())
                        .is_some_and(|issuers| {
                            issuers.iter().any(|iss| {
                                iss.get("module").and_then(|m| m.as_str()) == Some("internal")
                            })
                        });
                    if has_internal {
                        if let Some(subjects) = policy.get("subjects").and_then(|s| s.as_array()) {
                            for sub in subjects.iter().filter_map(|v| v.as_str()) {
                                internal_tls_hosts.insert(sub.to_ascii_lowercase());
                            }
                        } else {
                            global_internal_tls = true;
                        }
                    }
                }
            }
        }

        if let Some(servers) = root
            .get("apps")
            .and_then(|a| a.get("http"))
            .and_then(|h| h.get("servers"))
            .and_then(|s| s.as_object())
        {
            for (srv_name, srv_val) in servers {
                let server_http_only = srv_val
                    .get("listen")
                    .and_then(|l| l.as_array())
                    .is_some_and(|arr| arr.len() == 1 && arr[0].as_str() == Some(":80"))
                    || srv_val
                        .get("automatic_https")
                        .and_then(|a| a.get("disable"))
                        .and_then(|d| d.as_bool())
                        == Some(true);
                let skip_hosts: HashSet<String> = srv_val
                    .get("automatic_https")
                    .and_then(|a| a.get("skip"))
                    .and_then(|s| s.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| s.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default();

                let tls_ctx = JsonTlsContext {
                    server_http_only,
                    skip_hosts: &skip_hosts,
                    internal_hosts: &internal_tls_hosts,
                    global_internal: global_internal_tls,
                    load_files_certs: &load_files_certs,
                    has_load_pem,
                };

                if let Some(srv_routes) = srv_val.get("routes").and_then(|r| r.as_array()) {
                    for route_obj in srv_routes {
                        self.extract_routes_from_caddy_json_object(
                            route_obj,
                            &[],
                            0,
                            &tls_ctx,
                            &mut routes,
                            &mut preserved_directives,
                            &mut diagnostics,
                        );
                    }
                } else {
                    preserved_directives.push(format!("server({srv_name})"));
                }
            }
        } else {
            preserved_directives.push("external_json_root".to_string());
        }

        (routes, preserved_directives, diagnostics)
    }

    /// Recursively extracts reverse_proxy routes and nested subroutes from Caddy JSON route objects.
    #[allow(clippy::too_many_arguments)]
    fn extract_routes_from_caddy_json_object(
        &self,
        route_obj: &serde_json::Value,
        parent_hosts: &[String],
        depth: usize,
        tls_ctx: &JsonTlsContext<'_>,
        routes: &mut Vec<Route>,
        preserved_directives: &mut Vec<String>,
        diagnostics: &mut Vec<ConfigDiagnostic>,
    ) {
        if depth > MAX_JSON_SUBROUTE_DEPTH {
            diagnostics.push(ConfigDiagnostic {
                severity: DiagnosticSeverity::Error,
                message: format!(
                    "Caddy JSON subroute nesting exceeds maximum depth of {MAX_JSON_SUBROUTE_DEPTH}"
                ),
                line: None,
                directive: None,
            });
            return;
        }
        let mut hosts = parent_hosts.to_vec();
        if let Some(matches) = route_obj.get("match").and_then(|m| m.as_array()) {
            for m in matches {
                if let Some(host_list) = m.get("host").and_then(|h| h.as_array()) {
                    for h in host_list {
                        if let Some(host_str) = h.as_str() {
                            if !hosts.iter().any(|existing| existing == host_str) {
                                hosts.push(host_str.to_string());
                            }
                        }
                    }
                }
            }
        }

        if let Some(handlers) = route_obj.get("handle").and_then(|h| h.as_array()) {
            for h in handlers {
                let handler_type = h.get("handler").and_then(|t| t.as_str()).unwrap_or("");
                match handler_type {
                    "reverse_proxy" => {
                        let parsed_headers = extract_headers_from_caddy_json_handler(h);
                        if let Some(upstreams) = h.get("upstreams").and_then(|u| u.as_array()) {
                            for upstream_obj in upstreams {
                                if let Some(dial) =
                                    upstream_obj.get("dial").and_then(|d| d.as_str())
                                {
                                    if hosts.is_empty() {
                                        self.push_route_with_headers(
                                            ":80",
                                            dial,
                                            TlsMode::Disabled,
                                            parsed_headers.clone(),
                                            0,
                                            routes,
                                            diagnostics,
                                        );
                                    } else {
                                        for host in &hosts {
                                            let tls_mode = tls_ctx.resolve_tls_mode(host);
                                            self.push_route_with_headers(
                                                host,
                                                dial,
                                                tls_mode,
                                                parsed_headers.clone(),
                                                0,
                                                routes,
                                                diagnostics,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    "subroute" => {
                        if let Some(sub_routes) = h.get("routes").and_then(|r| r.as_array()) {
                            for sub_obj in sub_routes {
                                self.extract_routes_from_caddy_json_object(
                                    sub_obj,
                                    &hosts,
                                    depth + 1,
                                    tls_ctx,
                                    routes,
                                    preserved_directives,
                                    diagnostics,
                                );
                            }
                        }
                    }
                    _ => {
                        preserved_directives.push(format!("handler({}): {}", handler_type, h));
                    }
                }
            }
        }
    }

    #[allow(dead_code)]
    fn push_route(
        &self,
        domain_raw: &str,
        upstream_raw: &str,
        tls_mode: TlsMode,
        line: u32,
        routes: &mut Vec<Route>,
        diagnostics: &mut Vec<ConfigDiagnostic>,
    ) {
        self.push_route_with_headers(
            domain_raw,
            upstream_raw,
            tls_mode,
            Vec::new(),
            line,
            routes,
            diagnostics,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_route_with_headers(
        &self,
        domain_raw: &str,
        upstream_raw: &str,
        tls_mode: TlsMode,
        custom_headers: Vec<HeaderRule>,
        line: u32,
        routes: &mut Vec<Route>,
        diagnostics: &mut Vec<ConfigDiagnostic>,
    ) {
        let clean_domain = domain_raw
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let domain_str = clean_domain.split(':').next().unwrap_or(clean_domain);

        let domain = match DomainName::parse(domain_str) {
            Ok(d) => d,
            Err(DomainError::InvalidDomainName(msg)) => {
                diagnostics.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: format!("Invalid domain name '{domain_str}': {msg}"),
                    line: if line > 0 { Some(line) } else { None },
                    directive: Some(domain_raw.to_string()),
                });
                return;
            }
            Err(e) => {
                diagnostics.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: format!("Domain validation failed: {e}"),
                    line: if line > 0 { Some(line) } else { None },
                    directive: Some(domain_raw.to_string()),
                });
                return;
            }
        };

        let target = match UpstreamTarget::parse(upstream_raw) {
            Ok(t) => t,
            Err(DomainError::InvalidUpstreamTarget(msg)) => {
                diagnostics.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: format!("Invalid upstream target '{upstream_raw}': {msg}"),
                    line: if line > 0 { Some(line) } else { None },
                    directive: Some(upstream_raw.to_string()),
                });
                return;
            }
            Err(e) => {
                diagnostics.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: format!("Upstream validation failed: {e}"),
                    line: if line > 0 { Some(line) } else { None },
                    directive: Some(upstream_raw.to_string()),
                });
                return;
            }
        };

        let mut new_route = Route::new(
            ProjectId::new(),
            domain,
            target,
            tls_mode,
            current_epoch_s(),
        )
        .with_options(true, custom_headers);
        new_route.status = RouteStatus::Active;
        routes.push(new_route);
    }
}

struct JsonTlsContext<'a> {
    server_http_only: bool,
    skip_hosts: &'a HashSet<String>,
    internal_hosts: &'a HashSet<String>,
    global_internal: bool,
    load_files_certs: &'a [String],
    has_load_pem: bool,
}

impl JsonTlsContext<'_> {
    fn resolve_tls_mode(&self, host: &str) -> TlsMode {
        let lower = host.trim().to_ascii_lowercase();
        if self.server_http_only || self.skip_hosts.contains(&lower) {
            TlsMode::Disabled
        } else if self.internal_hosts.contains(&lower) || self.global_internal {
            TlsMode::InternalCa
        } else if self.has_load_pem
            || self.load_files_certs.iter().any(|c| c.contains(&lower))
            || self.load_files_certs.len() == 1
        {
            TlsMode::CustomCert
        } else {
            TlsMode::Auto
        }
    }
}

fn extract_headers_from_caddy_json_handler(handler: &serde_json::Value) -> Vec<HeaderRule> {
    let mut rules = Vec::new();
    let Some(headers_obj) = handler.get("headers").and_then(|v| v.as_object()) else {
        return rules;
    };
    for (dir_key, direction) in [
        ("request", HeaderDirection::Request),
        ("response", HeaderDirection::Response),
    ] {
        let Some(dir_obj) = headers_obj.get(dir_key).and_then(|v| v.as_object()) else {
            continue;
        };
        for op_key in ["set", "add"] {
            let Some(op_obj) = dir_obj.get(op_key).and_then(|v| v.as_object()) else {
                continue;
            };
            for (name, val) in op_obj {
                let first_val = match val {
                    serde_json::Value::Array(arr) => {
                        arr.first().and_then(|v| v.as_str()).map(str::to_string)
                    }
                    serde_json::Value::String(s) => Some(s.clone()),
                    _ => None,
                };
                if let Some(v) = first_val {
                    rules.push(HeaderRule::new(name.clone(), v, direction));
                }
            }
        }
    }
    rules
}

/// Generator for clean, standard Caddyfile representations.
fn format_caddyfile_tls_path(path: &str) -> String {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    trimmed.replace('\\', "/").replace('"', "\\\"")
}

#[derive(Debug, Default)]
pub struct CaddyConfigGenerator;

impl CaddyConfigGenerator {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Renders routes and preserved directives into Caddyfile format.
    #[must_use]
    pub fn generate_caddyfile(&self, routes: &[Route], preserved_directives: &[String]) -> String {
        self.generate_caddyfile_with_custom_certs(
            routes,
            preserved_directives,
            &std::collections::HashMap::new(),
        )
    }

    /// Renders routes and preserved directives into Caddyfile format with custom certificate mappings.
    #[must_use]
    pub fn generate_caddyfile_with_custom_certs(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_certs: &std::collections::HashMap<String, (String, String)>,
    ) -> String {
        let mut out = String::new();
        out.push_str("# LocOps Managed Gateway Configuration\n");
        out.push_str("# Automatically generated; edits will be synchronized.\n\n");

        // Categorize preserved directives cleanly by scope so output Caddyfile remains valid syntax
        let mut global_directives: Vec<&str> = Vec::new();
        let mut site_directives: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut top_level_comments: Vec<&str> = Vec::new();
        let mut top_level_blocks: Vec<&str> = Vec::new();

        for dir in preserved_directives {
            let trimmed = dir.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("handler(")
                || trimmed.starts_with("server(")
                || trimmed == "external_json_root"
            {
                continue;
            }
            if let Some(global_body) = trimmed.strip_prefix("@global:") {
                let g = global_body.trim();
                if !g.is_empty() {
                    let words: Vec<&str> = g.split_whitespace().collect();
                    let is_unsafe_admin = words.first().copied() == Some("admin")
                        && (words.len() != 2
                            || (words[1] != "off" && !is_safe_loopback_admin_listen(words[1])));
                    if !is_unsafe_admin {
                        global_directives.push(g);
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("@site(") {
                if let Some((site_domain, body)) = rest.split_once("):") {
                    let b = body.trim();
                    if !b.is_empty() {
                        site_directives
                            .entry(site_domain.trim())
                            .or_default()
                            .push(b);
                    }
                }
            } else if trimmed.starts_with("import ") || trimmed.starts_with('(') {
                top_level_blocks.push(trimmed);
            } else {
                top_level_comments.push(trimmed);
            }
        }

        if !global_directives.is_empty() {
            out.push_str("# Preserved global options\n{\n");
            for dir in global_directives {
                out.push_str("    ");
                out.push_str(dir);
                out.push('\n');
            }
            out.push_str("}\n\n");
        }

        if !top_level_blocks.is_empty() {
            out.push_str("# Preserved top-level blocks\n");
            for dir in top_level_blocks {
                out.push_str(dir);
                out.push('\n');
            }
            out.push('\n');
        }

        if !top_level_comments.is_empty() {
            out.push_str("# Preserved external directives (unscoped)\n");
            for dir in top_level_comments {
                out.push_str("# ");
                out.push_str(dir);
                out.push('\n');
            }
            out.push('\n');
        }

        if routes.is_empty() {
            out.push_str("# No active proxy routes configured\n");
            out.push_str(
                ":80 {\n    respond \"LocOps Gateway Online (No active routes)\" 200\n}\n",
            );
            return out;
        }

        let mut sorted_routes: Vec<&Route> = routes.iter().collect();
        sorted_routes.sort_by(|a, b| {
            a.domain
                .as_str()
                .cmp(b.domain.as_str())
                .then_with(|| a.id.0.cmp(&b.id.0))
        });

        for route in sorted_routes {
            if !locops_core::domain::is_valid_safe_target_host(route.target.host()) {
                continue;
            }
            let clean_domain = route.domain.to_string();
            let domain_str = if route.tls_mode == TlsMode::Disabled {
                format!("http://{clean_domain}")
            } else {
                clean_domain.clone()
            };
            let upstream_addr = route.target.address();

            let safe_headers: Vec<&HeaderRule> = route
                .custom_headers
                .iter()
                .filter(|h| {
                    locops_core::domain::is_valid_http_header_name(&h.name)
                        && locops_core::domain::is_valid_safe_header_value(&h.value)
                })
                .collect();

            out.push_str(&format!("{domain_str} {{\n"));
            if safe_headers.is_empty() {
                out.push_str(&format!("    reverse_proxy {upstream_addr}\n"));
            } else {
                out.push_str(&format!("    reverse_proxy {upstream_addr} {{\n"));
                for h in safe_headers {
                    let dir_str = match h.direction {
                        HeaderDirection::Request => "header_up",
                        HeaderDirection::Response => "header_down",
                    };
                    let safe_val: String = h
                        .value
                        .chars()
                        .map(|c| match c {
                            '\r' | '\n' => ' ',
                            other => other,
                        })
                        .collect::<String>()
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"");
                    out.push_str(&format!("        {dir_str} {} \"{safe_val}\"\n", h.name));
                }
                out.push_str("    }\n");
            }

            match route.tls_mode {
                TlsMode::Auto => {
                    // No explicit tls directive: Caddy native Auto HTTPS manages public ACME
                    // (Let's Encrypt / ZeroSSL) or internal CA for local domains automatically.
                }
                TlsMode::InternalCa => {
                    out.push_str("    tls internal\n");
                }
                TlsMode::Disabled => {
                    // Caddy automatically disables TLS for http:// prefixed domains.
                }
                TlsMode::CustomCert => {
                    if let Some((cert, key)) = custom_certs
                        .get(&clean_domain)
                        .or_else(|| custom_certs.get(&domain_str))
                    {
                        let cert_norm = format_caddyfile_tls_path(cert);
                        let key_norm = format_caddyfile_tls_path(key);
                        out.push_str(&format!("    tls \"{cert_norm}\" \"{key_norm}\"\n"));
                    } else {
                        out.push_str("    tls internal\n");
                    }
                }
            }

            if let Some(extra_dirs) = site_directives.get(clean_domain.as_str()) {
                for dir in extra_dirs {
                    // Do not emit duplicate tls line if route already rendered tls
                    if !(dir.starts_with("tls ") && route.tls_mode == TlsMode::CustomCert) {
                        out.push_str("    ");
                        out.push_str(dir);
                        out.push('\n');
                    }
                }
            }

            out.push_str("}\n\n");
        }

        out
    }
}

/// Pre-flight validator for candidate configurations.
#[derive(Debug, Default)]
pub struct CaddyConfigValidator;

impl CaddyConfigValidator {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Validates candidate routes through structural checks and optional `caddy validate` invocation.
    pub fn validate(
        &self,
        routes: &[Route],
        caddy_binary: Option<&Path>,
    ) -> Result<ValidationOutcome, AppError> {
        let mut seen_domains = HashSet::new();
        let mut diagnostics = Vec::new();
        let mut structured = Vec::new();

        let mut sorted_routes: Vec<&Route> = routes.iter().collect();
        sorted_routes.sort_by(|a, b| {
            a.domain
                .as_str()
                .cmp(b.domain.as_str())
                .then_with(|| a.id.0.cmp(&b.id.0))
        });

        for route in sorted_routes {
            let domain_str = route.domain.to_string();

            if domain_str.is_empty() {
                let msg = "Domain name must not be empty".to_string();
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: None,
                });
            }

            if !seen_domains.insert(domain_str.clone()) {
                let msg = format!(
                    "Duplicate domain collision detected in candidate routes: '{domain_str}'"
                );
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(domain_str.clone()),
                });
            }

            if route.target.port() == 0 {
                let msg = format!("Invalid upstream target port 0 for route '{domain_str}'");
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(route.target.address()),
                });
            }

            if !locops_core::domain::is_valid_safe_target_host(route.target.host()) {
                let msg = format!(
                    "Unsafe or malformed upstream target host '{}' for route '{domain_str}'",
                    route.target.host()
                );
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(route.target.host().to_string()),
                });
            }

            for header in &route.custom_headers {
                if let Err(err) = header.validate() {
                    let msg = format!("Unsafe header rule on route '{domain_str}': {err}");
                    diagnostics.push(msg.clone());
                    structured.push(ConfigDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        message: msg,
                        line: None,
                        directive: Some(header.name.clone()),
                    });
                }
            }
        }

        // If structural errors exist, return immediately before running external processes
        if !diagnostics.is_empty() {
            return Ok(ValidationOutcome {
                is_valid: false,
                diagnostics,
                structured_diagnostics: structured,
            });
        }

        // Optional process execution probe: run `caddy validate` if binary exists.
        // Always redact sensitive route headers before writing temporary validation input.
        if let Some(bin_path) = caddy_binary {
            if bin_path.exists() {
                let generator = CaddyConfigGenerator::new();
                let redacted_routes: Vec<Route> =
                    routes.iter().map(redact_route_sensitive_headers).collect();
                let caddyfile_content = generator.generate_caddyfile(&redacted_routes, &[]);

                if let Ok(temp_file) = PrivateTempConfigFile::create(
                    "locops-val",
                    "caddyfile",
                    caddyfile_content.as_bytes(),
                ) {
                    let mut cmd = Command::new(bin_path);
                    #[cfg(target_os = "windows")]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    cmd.arg("validate")
                        .arg("--adapter")
                        .arg("caddyfile")
                        .arg("--config")
                        .arg(temp_file.path());
                    let child_res = run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                    drop(temp_file);

                    match child_res {
                        Ok(output) if !output.status.success() => {
                            let stderr_text = String::from_utf8_lossy(&output.stderr);
                            let clean_err = stderr_text.trim();
                            let msg = format!("Caddy validate CLI rejected candidate: {clean_err}");
                            diagnostics.push(msg.clone());
                            structured.push(ConfigDiagnostic {
                                severity: DiagnosticSeverity::Error,
                                message: msg,
                                line: None,
                                directive: None,
                            });
                            return Ok(ValidationOutcome {
                                is_valid: false,
                                diagnostics,
                                structured_diagnostics: structured,
                            });
                        }
                        Err(e) => {
                            let msg = format!("Caddy validate execution failed: {e}");
                            diagnostics.push(msg.clone());
                            structured.push(ConfigDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                message: msg,
                                line: None,
                                directive: None,
                            });
                        }
                        Ok(_) => {}
                    }
                }
            }
        }

        Ok(ValidationOutcome::success())
    }
}

/// Orchestration service for Caddy configuration inspection, import, validation, apply, and rollback.
#[derive(Debug)]
pub struct CaddyConfigService {
    parser: CaddyConfigParser,
    generator: CaddyConfigGenerator,
    validator: CaddyConfigValidator,
    admin_client: Arc<dyn CaddyAdminClientPort>,
}

impl CaddyConfigService {
    #[must_use]
    pub fn new(admin_client: Arc<dyn CaddyAdminClientPort>) -> Self {
        Self {
            parser: CaddyConfigParser::new(),
            generator: CaddyConfigGenerator::new(),
            validator: CaddyConfigValidator::new(),
            admin_client,
        }
    }

    /// Inspects the active Caddy configuration.
    pub fn inspect(
        &self,
        endpoint: Option<&str>,
        raw_caddyfile: Option<&str>,
    ) -> Result<CaddyConfigInspection, AppError> {
        let ep = endpoint.unwrap_or(DEFAULT_ADMIN_ENDPOINT);

        // If raw Caddyfile is provided directly, inspect it
        if let Some(caddyfile) = raw_caddyfile {
            let (routes, unmanaged, diagnostics) = self.parser.parse_caddyfile(caddyfile);
            let is_valid = !diagnostics
                .iter()
                .any(|d| d.severity == DiagnosticSeverity::Error);
            let redacted_raw = redact_caddyfile_sensitive_headers(caddyfile);
            let redacted_unmanaged: Vec<String> = unmanaged
                .into_iter()
                .map(|d| redact_preserved_directive(&d))
                .collect();

            return Ok(CaddyConfigInspection {
                mode: if redacted_unmanaged.is_empty() {
                    GatewayManagementMode::LocOpsManaged
                } else {
                    GatewayManagementMode::Hybrid
                },
                raw_content: Some(redacted_raw),
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: routes,
                unmanaged_directives: redacted_unmanaged,
                is_valid,
                diagnostics,
            });
        }

        // Otherwise query Admin API JSON configuration
        match self.admin_client.get_active_config_json(ep, 2000) {
            Ok(Some(json_str)) => {
                let safe_json = redact_caddy_json_secrets(&json_str);
                let (routes, unmanaged, diagnostics) = self.parser.parse_caddy_json(&safe_json);
                let is_valid = !diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Error);

                Ok(CaddyConfigInspection {
                    mode: if unmanaged.is_empty() {
                        GatewayManagementMode::LocOpsManaged
                    } else {
                        GatewayManagementMode::ExternallyManaged
                    },
                    raw_content: Some(safe_json),
                    format: CaddyConfigSourceFormat::Json,
                    discovered_routes: routes,
                    unmanaged_directives: unmanaged,
                    is_valid,
                    diagnostics,
                })
            }
            Ok(None) => Ok(CaddyConfigInspection {
                mode: GatewayManagementMode::LocOpsManaged,
                raw_content: None,
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: Vec::new(),
                unmanaged_directives: Vec::new(),
                is_valid: true,
                diagnostics: Vec::new(),
            }),
            Err(e) => Ok(CaddyConfigInspection {
                mode: GatewayManagementMode::LocOpsManaged,
                raw_content: None,
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: Vec::new(),
                unmanaged_directives: Vec::new(),
                is_valid: false,
                diagnostics: vec![ConfigDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!("Could not inspect active Caddy configuration: {e}"),
                    line: None,
                    directive: None,
                }],
            }),
        }
    }

    /// Previews an external configuration import before committing changes.
    pub fn preview_import(
        &self,
        content: &str,
        format: CaddyConfigSourceFormat,
    ) -> Result<CaddyConfigImportPreview, AppError> {
        let (routes, preserved, parse_diagnostics) = match format {
            CaddyConfigSourceFormat::Caddyfile => self.parser.parse_caddyfile(content),
            CaddyConfigSourceFormat::Json => self.parser.parse_caddy_json(content),
        };

        let validation = self.validator.validate(&routes, None)?;
        let mut all_diagnostics = validation.diagnostics;
        let mut structured = validation.structured_diagnostics;

        if let Err(policy_err) = validate_caddy_admin_listen_policy(content, format) {
            all_diagnostics.push(policy_err.message.clone());
            structured.push(ConfigDiagnostic {
                severity: DiagnosticSeverity::Error,
                message: policy_err.message,
                line: None,
                directive: Some("admin".to_string()),
            });
        }

        for d in parse_diagnostics {
            all_diagnostics.push(d.message.clone());
            structured.push(d);
        }

        let is_valid = !structured
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error);

        let candidate_hash = compute_routes_hash(&routes);

        Ok(CaddyConfigImportPreview {
            source_format: format,
            total_routes_found: routes.len(),
            imported_routes: routes,
            preserved_directives: preserved,
            unsupported_directives: Vec::new(),
            validation: ValidationOutcome {
                is_valid,
                diagnostics: all_diagnostics,
                structured_diagnostics: structured,
            },
            candidate_hash,
        })
    }

    /// Generates valid Caddyfile from routes and preserved directives.
    #[must_use]
    pub fn generate_caddyfile(&self, routes: &[Route], preserved_directives: &[String]) -> String {
        self.generator
            .generate_caddyfile(routes, preserved_directives)
    }

    /// Generates valid Caddyfile with explicit custom certificate paths.
    #[must_use]
    pub fn generate_caddyfile_with_custom_certs(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        self.generator.generate_caddyfile_with_custom_certs(
            routes,
            preserved_directives,
            custom_certs,
        )
    }

    /// Dry-run validates a candidate route set.
    pub fn validate_candidate(
        &self,
        routes: &[Route],
        binary_path: Option<&Path>,
    ) -> Result<ValidationOutcome, AppError> {
        self.validator.validate(routes, binary_path)
    }

    /// Atomically applies candidate routes with pre-snapshot history and automated rollback on failure.
    pub fn apply(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_with_custom_certs(
            routes,
            preserved_directives,
            &HashMap::new(),
            endpoint,
            binary_path,
            history,
            active_snapshot,
        )
    }

    fn render_payload_with_pems(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
        endpoint: &str,
    ) -> (String, &'static str, bool) {
        let uses_custom_pems = routes.iter().any(|r| {
            r.tls_mode == TlsMode::CustomCert && custom_cert_pems.contains_key(r.domain.as_str())
        });
        if !uses_custom_pems {
            return (
                self.generate_caddyfile(routes, preserved_directives),
                "text/caddyfile",
                false,
            );
        }

        if !preserved_directives.is_empty() {
            // Adapt hybrid Caddyfile without file paths, then inject in-memory load_pem certs.
            let adapt_caddyfile = self.generate_caddyfile(routes, preserved_directives);
            if let Ok(adapted_json) =
                self.admin_client
                    .adapt_caddyfile(endpoint, &adapt_caddyfile, 2500)
            {
                if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&adapted_json) {
                    let pem_entries = collect_unique_load_pem_entries(routes, custom_cert_pems);
                    if !pem_entries.is_empty() {
                        if let Some(root_obj) = root.as_object_mut() {
                            let apps_val = root_obj
                                .entry("apps")
                                .or_insert_with(|| serde_json::json!({}));
                            if let Some(apps_obj) = apps_val.as_object_mut() {
                                let tls_val = apps_obj
                                    .entry("tls")
                                    .or_insert_with(|| serde_json::json!({}));
                                if let Some(tls_obj) = tls_val.as_object_mut() {
                                    let certs_val = tls_obj
                                        .entry("certificates")
                                        .or_insert_with(|| serde_json::json!({}));
                                    if let Some(certs_obj) = certs_val.as_object_mut() {
                                        certs_obj.insert(
                                            "load_pem".to_string(),
                                            serde_json::Value::Array(pem_entries),
                                        );
                                    }
                                }
                            }
                        }
                        if let Ok(serialized) = serde_json::to_string(&root) {
                            return (serialized, "application/json", true);
                        }
                    }
                }
            }
        }

        (
            generate_caddy_json_with_pem(routes, custom_cert_pems),
            "application/json",
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_or_rollback_load(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        endpoint: &str,
        start_time: SystemTime,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
        previous_snapshot: GatewayConfigSnapshot,
        load_result: Result<(), AppError>,
        mut rollback_payload: String,
        rollback_content_type: &'static str,
        zeroize_rollback: bool,
    ) -> Result<ApplyOutcome, AppError> {
        match load_result {
            Ok(()) => {
                let snapshot_id = format!("snap-{}", Uuid::new_v4());
                let now = current_epoch_s();
                *active_snapshot = GatewayConfigSnapshot {
                    id: snapshot_id.clone(),
                    timestamp_epoch_s: now,
                    routes: routes.to_vec(),
                    config_hash: compute_routes_hash(routes),
                    mode: if preserved_directives.is_empty() {
                        GatewayManagementMode::LocOpsManaged
                    } else {
                        GatewayManagementMode::Hybrid
                    },
                };

                let elapsed = SystemTime::now()
                    .duration_since(start_time)
                    .unwrap_or_default()
                    .as_millis() as u64;

                Ok(ApplyOutcome::success_with_snapshot(
                    routes.len(),
                    snapshot_id,
                    elapsed,
                ))
            }
            Err(load_err) => {
                tracing::warn!(
                    "Caddy configuration apply failed: {load_err}; executing automatic rollback to snapshot '{}'",
                    previous_snapshot.id
                );

                let rb_result = self.admin_client.load_config(
                    endpoint,
                    &rollback_payload,
                    rollback_content_type,
                    3500,
                );
                if zeroize_rollback {
                    rollback_payload.zeroize();
                }

                history.pop();

                match rb_result {
                    Ok(()) => Ok(ApplyOutcome::failure(format!(
                        "Failed to load candidate into Caddy: {load_err}. Automatically rolled back to previous snapshot '{}'",
                        previous_snapshot.id
                    ))),
                    Err(rb_err) => Err(AppError::gateway(format!(
                        "Failed to load candidate into Caddy ({load_err}) AND automatic rollback to snapshot '{}' failed ({rb_err})",
                        previous_snapshot.id
                    ))),
                }
            }
        }
    }

    /// Atomically applies candidate routes (with custom cert paths) and automated rollback on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_custom_certs(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        let start_time = SystemTime::now();

        let val = self.validate_candidate(routes, binary_path)?;
        if !val.is_valid {
            return Ok(ApplyOutcome::failure(format!(
                "Candidate configuration validation failed: {}",
                val.diagnostics.join("; ")
            )));
        }

        let previous_snapshot = active_snapshot.clone();
        history.push(previous_snapshot.clone());

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(routes, preserved_directives, custom_certs),
            active_listen.as_deref(),
        );
        let load_res = self
            .admin_client
            .load_config(endpoint, &caddyfile, "text/caddyfile", 3500);
        let rollback_caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(
                &previous_snapshot.routes,
                preserved_directives,
                custom_certs,
            ),
            active_listen.as_deref(),
        );

        self.commit_or_rollback_load(
            routes,
            preserved_directives,
            endpoint,
            start_time,
            history,
            active_snapshot,
            previous_snapshot,
            load_res,
            rollback_caddyfile,
            "text/caddyfile",
            false,
        )
    }

    /// Atomically applies candidate routes using in-memory `tls.certificates.load_pem` JSON delivery
    /// whenever custom TLS certificates are bound (avoiding service-account filesystem ACL issues).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_custom_cert_pems(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        let start_time = SystemTime::now();

        let val = self.validate_candidate(routes, binary_path)?;
        if !val.is_valid {
            return Ok(ApplyOutcome::failure(format!(
                "Candidate configuration validation failed: {}",
                val.diagnostics.join("; ")
            )));
        }

        let previous_snapshot = active_snapshot.clone();
        history.push(previous_snapshot.clone());

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let (mut payload, content_type, zeroize_payload) =
            self.render_payload_with_pems(routes, preserved_directives, custom_cert_pems, endpoint);
        let adjusted_payload =
            ensure_payload_preserves_admin_listen(&payload, content_type, active_listen.as_deref());
        if zeroize_payload {
            payload.zeroize();
        }
        let mut adjusted_payload = adjusted_payload;
        let load_res =
            self.admin_client
                .load_config(endpoint, &adjusted_payload, content_type, 3500);
        if zeroize_payload {
            adjusted_payload.zeroize();
        }

        let (mut rb_raw, rb_content_type, rb_zeroize) = self.render_payload_with_pems(
            &previous_snapshot.routes,
            preserved_directives,
            custom_cert_pems,
            endpoint,
        );
        let rb_payload = ensure_payload_preserves_admin_listen(
            &rb_raw,
            rb_content_type,
            active_listen.as_deref(),
        );
        if rb_zeroize {
            rb_raw.zeroize();
        }

        self.commit_or_rollback_load(
            routes,
            preserved_directives,
            endpoint,
            start_time,
            history,
            active_snapshot,
            previous_snapshot,
            load_res,
            rb_payload,
            rb_content_type,
            rb_zeroize,
        )
    }

    /// Rolls back configuration to a previous snapshot by ID or last-known-good.
    pub fn rollback(
        &self,
        endpoint: &str,
        snapshot_id: Option<&str>,
        preserved_directives: &[String],
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<RollbackOutcome, AppError> {
        self.rollback_with_custom_certs(
            endpoint,
            snapshot_id,
            preserved_directives,
            &HashMap::new(),
            history,
            active_snapshot,
        )
    }

    /// Rolls back configuration with custom certificate path mappings preserved.
    pub fn rollback_with_custom_certs(
        &self,
        endpoint: &str,
        snapshot_id: Option<&str>,
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<RollbackOutcome, AppError> {
        let target_snapshot = if let Some(id) = snapshot_id {
            history
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "snapshot '{id}' not found in Caddy provider history"
                    ))
                })?
        } else {
            history.pop().ok_or_else(|| {
                AppError::not_found(
                    "no previous snapshot available for rollback in Caddy provider".to_string(),
                )
            })?
        };

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        // Render restored Caddyfile (preserving custom certs and active non-default admin listen)
        let restored_caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(
                &target_snapshot.routes,
                preserved_directives,
                custom_certs,
            ),
            active_listen.as_deref(),
        );
        self.admin_client
            .load_config(endpoint, &restored_caddyfile, "text/caddyfile", 3500)
            .map_err(|e| {
                AppError::gateway(format!(
                    "failed to push restored configuration to Caddy Admin API: {e}"
                ))
            })?;

        let restored_id = target_snapshot.id.clone();
        let restored_count = target_snapshot.routes.len();
        *active_snapshot = target_snapshot;

        Ok(RollbackOutcome::success(restored_id, restored_count))
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats safely.
    pub fn convert_config_format(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
        endpoint: &str,
        binary_path: Option<&Path>,
    ) -> Result<ConfigConversionResult, AppError> {
        self.convert_config_format_with_cert_hints(
            content,
            from_format,
            to_format,
            endpoint,
            binary_path,
            &HashMap::new(),
        )
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats safely,
    /// using optional domain-to-(cert, key) hints for reconstructing `CustomCert` directives.
    pub fn convert_config_format_with_cert_hints(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
        endpoint: &str,
        binary_path: Option<&Path>,
        domain_cert_hints: &HashMap<String, (String, String)>,
    ) -> Result<ConfigConversionResult, AppError> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(AppError::validation(
                "Configuration content cannot be empty",
            ));
        }
        if content.len() > MAX_CONFIG_IMPORT_BYTES {
            return Err(AppError::validation(format!(
                "Configuration exceeds maximum allowed size of {} bytes",
                MAX_CONFIG_IMPORT_BYTES
            )));
        }

        if from_format == to_format {
            if to_format == CaddyConfigSourceFormat::Json {
                let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                    AppError::validation(format!("Malformed Caddy JSON configuration: {e}"))
                })?;
                let formatted = serde_json::to_string_pretty(&val)
                    .map_err(|e| AppError::internal(format!("Failed formatting JSON: {e}")))?;
                return Ok(ConfigConversionResult {
                    converted_content: formatted,
                    target_format: to_format,
                    warnings: Vec::new(),
                    has_lossy_blocks: false,
                    used_offline_fallback: false,
                });
            }
            return Ok(ConfigConversionResult {
                converted_content: content.to_string(),
                target_format: to_format,
                warnings: Vec::new(),
                has_lossy_blocks: false,
                used_offline_fallback: false,
            });
        }

        validate_caddy_admin_listen_policy(trimmed, from_format)?;

        match (from_format, to_format) {
            (CaddyConfigSourceFormat::Caddyfile, CaddyConfigSourceFormat::Json) => {
                // 1. Prefer live Caddy Admin API `/adapt` (lossless official adapter)
                match self.admin_client.adapt_caddyfile(endpoint, content, 2500) {
                    Ok(adapted_json) => {
                        return Ok(ConfigConversionResult {
                            converted_content: adapted_json,
                            target_format: CaddyConfigSourceFormat::Json,
                            warnings: Vec::new(),
                            has_lossy_blocks: false,
                            used_offline_fallback: false,
                        });
                    }
                    Err(err)
                        if matches!(
                            err.category,
                            locops_core::domain::app_error::ErrorCategory::Validation
                        ) =>
                    {
                        return Err(err);
                    }
                    Err(_) => {
                        // Admin API unreachable or returned non-validation error; try CLI binary next
                    }
                }

                // 2. Fallback to `caddy adapt --adapter caddyfile` when binary is available
                if let Some(bin_path) = binary_path {
                    if bin_path.exists() {
                        if let Ok(temp_file) = PrivateTempConfigFile::create(
                            "locops-adapt",
                            "caddyfile",
                            content.as_bytes(),
                        ) {
                            let mut cmd = Command::new(bin_path);
                            #[cfg(target_os = "windows")]
                            {
                                use std::os::windows::process::CommandExt;
                                cmd.creation_flags(0x0800_0000);
                            }
                            cmd.arg("adapt")
                                .arg("--adapter")
                                .arg("caddyfile")
                                .arg("--config")
                                .arg(temp_file.path());
                            let out_res =
                                run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                            drop(temp_file);

                            if let Ok(output) = out_res {
                                if output.status.success() {
                                    let stdout =
                                        String::from_utf8_lossy(&output.stdout).to_string();
                                    let formatted =
                                        serde_json::from_str::<serde_json::Value>(&stdout)
                                            .ok()
                                            .and_then(|v| serde_json::to_string_pretty(&v).ok())
                                            .unwrap_or(stdout);
                                    return Ok(ConfigConversionResult {
                                        converted_content: formatted,
                                        target_format: CaddyConfigSourceFormat::Json,
                                        warnings: Vec::new(),
                                        has_lossy_blocks: false,
                                        used_offline_fallback: false,
                                    });
                                } else {
                                    let stderr_text =
                                        String::from_utf8_lossy(&output.stderr).trim().to_string();
                                    return Err(AppError::validation(format!(
                                        "Caddy adapt syntax error: {stderr_text}"
                                    )));
                                }
                            }
                        }
                    }
                }

                // 3. Deterministic structured offline parser fallback
                let (converted_json, mut extra_warnings, has_lossy) =
                    crate::caddy::converter::convert_caddyfile_to_json_offline(content)?;
                let mut warnings = vec![
                    "Converted offline without a running Caddy process; review any lossy warnings before applying."
                        .to_string(),
                ];
                warnings.append(&mut extra_warnings);

                Ok(ConfigConversionResult {
                    converted_content: converted_json,
                    target_format: CaddyConfigSourceFormat::Json,
                    warnings,
                    has_lossy_blocks: has_lossy,
                    used_offline_fallback: true,
                })
            }
            (CaddyConfigSourceFormat::Json, CaddyConfigSourceFormat::Caddyfile) => {
                let root: serde_json::Value = serde_json::from_str(trimmed)
                    .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
                let (rendered, warnings) =
                    crate::caddy::converter::convert_json_to_caddyfile_with_cert_hints(
                        &root,
                        domain_cert_hints,
                    );
                let has_lossy = !warnings.is_empty();
                Ok(ConfigConversionResult {
                    converted_content: rendered,
                    target_format: CaddyConfigSourceFormat::Caddyfile,
                    warnings,
                    has_lossy_blocks: has_lossy,
                    used_offline_fallback: false,
                })
            }
            _ => unreachable!(),
        }
    }

    /// Validates and applies a raw configuration string directly to Caddy (`text/caddyfile` or `application/json`).
    pub fn apply_raw_config_payload(
        &self,
        raw_content: &str,
        format: CaddyConfigSourceFormat,
        binary_path: Option<&Path>,
        endpoint: &str,
    ) -> Result<(), AppError> {
        let content_type = match format {
            CaddyConfigSourceFormat::Json => {
                serde_json::from_str::<serde_json::Value>(raw_content.trim())
                    .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
                "application/json"
            }
            CaddyConfigSourceFormat::Caddyfile => {
                let (_, _, diags) = self.parser.parse_caddyfile(raw_content);
                if let Some(err) = diags
                    .iter()
                    .find(|d| d.severity == DiagnosticSeverity::Error)
                {
                    return Err(AppError::validation(format!(
                        "Invalid Caddyfile syntax: {}",
                        err.message
                    )));
                }
                "text/caddyfile"
            }
        };

        validate_caddy_admin_listen_policy(raw_content, format)?;

        if let Some(bin_path) = binary_path {
            if bin_path.exists() {
                let ext = if format == CaddyConfigSourceFormat::Json {
                    "json"
                } else {
                    "caddyfile"
                };
                if let Ok(temp_file) =
                    PrivateTempConfigFile::create("locops-raw-val", ext, raw_content.as_bytes())
                {
                    let mut cmd = Command::new(bin_path);
                    #[cfg(target_os = "windows")]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    cmd.arg("validate");
                    if format == CaddyConfigSourceFormat::Caddyfile {
                        cmd.arg("--adapter").arg("caddyfile");
                    }
                    cmd.arg("--config").arg(temp_file.path());
                    let res = run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                    drop(temp_file);
                    if let Ok(output) = res {
                        if !output.status.success() {
                            let stderr_text =
                                String::from_utf8_lossy(&output.stderr).trim().to_string();
                            return Err(AppError::validation(format!(
                                "Caddy validate rejected configuration: {stderr_text}"
                            )));
                        }
                    }
                }
            }
        }

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let effective_payload = ensure_payload_preserves_admin_listen(
            raw_content,
            content_type,
            active_listen.as_deref(),
        );
        self.admin_client
            .load_config(endpoint, &effective_payload, content_type, 3500)
            .map_err(|e| AppError::gateway(format!("Failed applying configuration to Caddy: {e}")))
    }

    /// Reads the live `/config/admin/listen` address if Caddy is reachable and bound to a
    /// non-default loopback endpoint (e.g. `127.0.0.1:2019` instead of `localhost:2019`),
    /// preventing `WSAEADDRINUSE` socket rebind failures on Windows during `POST /load`.
    fn detect_active_non_default_admin_listen(&self, endpoint: &str) -> Option<String> {
        let raw = self
            .admin_client
            .get_active_config_json(endpoint, 1500)
            .ok()??;
        let parsed: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let listen = parsed
            .get("admin")
            .and_then(|a| a.get("listen"))
            .and_then(|l| l.as_str())?
            .trim();
        if listen.is_empty()
            || listen.eq_ignore_ascii_case("localhost:2019")
            || listen.contains('\n')
            || listen.contains('\r')
            || listen.contains('{')
            || listen.contains('}')
        {
            return None;
        }
        let is_loopback = listen.starts_with("127.0.0.1:")
            || listen.starts_with("[::1]:")
            || listen.starts_with("localhost:");
        is_loopback.then(|| listen.to_string())
    }
}

/// Ensures a Caddyfile preserves `admin <listen>` when the live Caddy process uses a custom
/// loopback admin endpoint instead of `localhost:2019`.
#[must_use]
pub fn ensure_caddyfile_preserves_admin_listen(
    caddyfile: &str,
    active_listen: Option<&str>,
) -> String {
    let Some(listen) = active_listen.map(str::trim).filter(|s| !s.is_empty()) else {
        return caddyfile.to_string();
    };

    let lines: Vec<&str> = caddyfile.lines().collect();
    let mut first_code_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        first_code_idx = Some(idx);
        break;
    }

    if let Some(start_idx) = first_code_idx {
        if lines[start_idx].trim() == "{" {
            let mut end_idx: Option<usize> = None;
            let mut has_admin = false;
            for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
                let trimmed = line.trim();
                if trimmed == "}" {
                    end_idx = Some(idx);
                    break;
                }
                if trimmed == "admin"
                    || trimmed.starts_with("admin ")
                    || trimmed.starts_with("admin\t")
                {
                    has_admin = true;
                }
            }
            if end_idx.is_some() {
                if has_admin {
                    return caddyfile.to_string();
                }
                let mut out = String::with_capacity(caddyfile.len() + listen.len() + 24);
                for (idx, line) in lines.iter().enumerate() {
                    out.push_str(line);
                    out.push('\n');
                    if idx == start_idx {
                        out.push_str(&format!("    admin {listen}\n"));
                    }
                }
                return out;
            }
        }
    }

    format!("{{\n    admin {listen}\n}}\n\n{caddyfile}")
}

/// Ensures a Caddy JSON payload preserves `"admin": {"listen": ...}` when absent.
#[must_use]
pub fn ensure_json_preserves_admin_listen(json_str: &str, active_listen: Option<&str>) -> String {
    let Some(listen) = active_listen.map(str::trim).filter(|s| !s.is_empty()) else {
        return json_str.to_string();
    };
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return json_str.to_string();
    };
    let Some(obj) = root.as_object_mut() else {
        return json_str.to_string();
    };
    if obj.contains_key("admin") {
        return json_str.to_string();
    }
    obj.insert("admin".to_string(), serde_json::json!({ "listen": listen }));
    serde_json::to_string(&root).unwrap_or_else(|_| json_str.to_string())
}

fn ensure_payload_preserves_admin_listen(
    payload: &str,
    content_type: &str,
    active_listen: Option<&str>,
) -> String {
    if content_type.contains("json") {
        ensure_json_preserves_admin_listen(payload, active_listen)
    } else {
        ensure_caddyfile_preserves_admin_listen(payload, active_listen)
    }
}

/// Result of converting a Gateway configuration between Caddyfile and JSON formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigConversionResult {
    pub converted_content: String,
    pub target_format: CaddyConfigSourceFormat,
    pub warnings: Vec<String>,
    pub has_lossy_blocks: bool,
    pub used_offline_fallback: bool,
}

fn collect_unique_load_pem_entries(
    routes: &[Route],
    custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
) -> Vec<serde_json::Value> {
    let mut seen = HashSet::<(String, String)>::new();
    let mut entries = Vec::new();
    let mut sorted_routes: Vec<&Route> = routes.iter().collect();
    sorted_routes.sort_by(|a, b| {
        a.domain
            .as_str()
            .cmp(b.domain.as_str())
            .then_with(|| a.id.0.cmp(&b.id.0))
    });
    for route in sorted_routes {
        if route.tls_mode != TlsMode::CustomCert {
            continue;
        }
        let domain_str = route.domain.as_str();
        if let Some(pair) = custom_cert_pems.get(domain_str) {
            let key_tuple = (pair.cert_pem.clone(), pair.key_pem.clone());
            if seen.insert(key_tuple) {
                entries.push(serde_json::json!({
                    "certificate": pair.cert_pem,
                    "key": pair.key_pem
                }));
            }
        }
    }
    entries
}

fn build_caddy_json_internal(
    routes: &[Route],
    custom_certs: &HashMap<String, (String, String)>,
    custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
) -> String {
    let mut sorted_routes: Vec<&Route> = routes.iter().collect();
    sorted_routes.sort_by(|a, b| {
        a.domain
            .as_str()
            .cmp(b.domain.as_str())
            .then_with(|| a.id.0.cmp(&b.id.0))
    });

    let mut json_routes = Vec::new();
    let mut disable_https_hosts = Vec::new();
    let mut internal_tls_hosts = Vec::new();
    let mut custom_cert_files = Vec::new();
    let mut seen_pem_pairs = HashSet::<(String, String)>::new();
    let mut custom_cert_pems_list = Vec::new();

    for route in sorted_routes {
        let domain_str = route.domain.to_string();
        let upstream = route.target.address();

        let mut rp_handler = serde_json::json!({
            "handler": "reverse_proxy",
            "upstreams": [{ "dial": upstream }],
        });

        if !route.custom_headers.is_empty() {
            let mut req_set = serde_json::Map::new();
            let mut resp_set = serde_json::Map::new();
            for h in &route.custom_headers {
                match h.direction {
                    HeaderDirection::Request => {
                        req_set.insert(
                            h.name.clone(),
                            serde_json::Value::Array(vec![serde_json::Value::String(
                                h.value.clone(),
                            )]),
                        );
                    }
                    HeaderDirection::Response => {
                        resp_set.insert(
                            h.name.clone(),
                            serde_json::Value::Array(vec![serde_json::Value::String(
                                h.value.clone(),
                            )]),
                        );
                    }
                }
            }
            let mut headers_obj = serde_json::Map::new();
            if !req_set.is_empty() {
                headers_obj.insert("request".to_string(), serde_json::json!({ "set": req_set }));
            }
            if !resp_set.is_empty() {
                headers_obj.insert(
                    "response".to_string(),
                    serde_json::json!({ "set": resp_set }),
                );
            }
            if let Some(obj) = rp_handler.as_object_mut() {
                obj.insert(
                    "headers".to_string(),
                    serde_json::Value::Object(headers_obj),
                );
            }
        }

        json_routes.push(serde_json::json!({
            "match": [{ "host": [domain_str.clone()] }],
            "handle": [{
                "handler": "subroute",
                "routes": [{ "handle": [rp_handler] }]
            }],
            "terminal": true
        }));

        match route.tls_mode {
            TlsMode::Disabled => disable_https_hosts.push(domain_str),
            TlsMode::InternalCa => internal_tls_hosts.push(domain_str),
            TlsMode::CustomCert => {
                if let Some(pair) = custom_cert_pems.get(&domain_str) {
                    if seen_pem_pairs.insert((pair.cert_pem.clone(), pair.key_pem.clone())) {
                        custom_cert_pems_list.push(serde_json::json!({
                            "certificate": pair.cert_pem,
                            "key": pair.key_pem
                        }));
                    }
                } else if let Some((cert, key)) = custom_certs.get(&domain_str) {
                    custom_cert_files.push(serde_json::json!({
                        "certificate": cert,
                        "key": key
                    }));
                } else {
                    internal_tls_hosts.push(domain_str);
                }
            }
            TlsMode::Auto => {}
        }
    }

    let mut server = serde_json::json!({
        "listen": [":80", ":443"],
        "routes": json_routes
    });

    if !disable_https_hosts.is_empty() {
        if let Some(obj) = server.as_object_mut() {
            obj.insert(
                "automatic_https".to_string(),
                serde_json::json!({ "skip": disable_https_hosts }),
            );
        }
    }

    let mut apps = serde_json::json!({
        "http": {
            "servers": {
                "locops": server
            }
        }
    });

    if !internal_tls_hosts.is_empty()
        || !custom_cert_files.is_empty()
        || !custom_cert_pems_list.is_empty()
    {
        let mut tls_obj = serde_json::Map::new();
        if !custom_cert_pems_list.is_empty() || !custom_cert_files.is_empty() {
            let mut certs_obj = serde_json::Map::new();
            if !custom_cert_pems_list.is_empty() {
                certs_obj.insert(
                    "load_pem".to_string(),
                    serde_json::Value::Array(custom_cert_pems_list),
                );
            }
            if !custom_cert_files.is_empty() {
                certs_obj.insert(
                    "load_files".to_string(),
                    serde_json::Value::Array(custom_cert_files),
                );
            }
            tls_obj.insert(
                "certificates".to_string(),
                serde_json::Value::Object(certs_obj),
            );
        }
        if !internal_tls_hosts.is_empty() {
            tls_obj.insert(
                "automation".to_string(),
                serde_json::json!({
                    "policies": [{
                        "subjects": internal_tls_hosts,
                        "issuers": [{ "module": "internal" }]
                    }]
                }),
            );
        }
        if let Some(apps_obj) = apps.as_object_mut() {
            apps_obj.insert("tls".to_string(), serde_json::Value::Object(tls_obj));
        }
    }

    let root = serde_json::json!({ "apps": apps });
    serde_json::to_string_pretty(&root).unwrap_or_else(|_| "{}".to_string())
}

/// Generates a clean canonical Caddy v2 JSON representation for LocOps routes.
#[must_use]
pub fn generate_caddy_json(
    routes: &[Route],
    custom_certs: &HashMap<String, (String, String)>,
) -> String {
    build_caddy_json_internal(routes, custom_certs, &HashMap::new())
}

/// Generates a clean canonical Caddy v2 JSON representation using in-memory PEM pairs
/// (`apps.tls.certificates.load_pem`) for `CustomCert` routes.
#[must_use]
pub fn generate_caddy_json_with_pem(
    routes: &[Route],
    custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
) -> String {
    build_caddy_json_internal(routes, &HashMap::new(), custom_cert_pems)
}

pub fn compute_routes_hash(routes: &[Route]) -> String {
    let mut hasher = Sha256::new();
    for route in routes {
        hasher.update(route.id.0.as_bytes());
        hasher.update(route.domain.to_string().as_bytes());
        hasher.update(route.target.address().as_bytes());
        hasher.update(format!("{:?}", route.tls_mode).as_bytes());
        hasher.update(if route.websocket_support {
            b"ws1"
        } else {
            b"ws0"
        });
        for h in &route.custom_headers {
            hasher.update(format!("{:?}:{}:{}", h.direction, h.name, h.value).as_bytes());
        }
    }
    format!("{:x}", hasher.finalize())
}

/// Computes a deterministic hash across all routes including their active/inactive status,
/// sorted by domain and ID for snapshot deduplication.
#[must_use]
pub fn compute_routes_state_hash(routes: &[Route]) -> String {
    let mut sorted: Vec<&Route> = routes.iter().collect();
    sorted.sort_by(|a, b| {
        a.domain
            .as_str()
            .cmp(b.domain.as_str())
            .then(a.id.0.cmp(&b.id.0))
    });

    let mut hasher = Sha256::new();
    for route in sorted {
        hasher.update(route.id.0.as_bytes());
        hasher.update(route.domain.to_string().as_bytes());
        hasher.update(route.target.address().as_bytes());
        hasher.update(format!("{:?}:{:?}", route.tls_mode, route.status).as_bytes());
        hasher.update(if route.websocket_support {
            b"ws1"
        } else {
            b"ws0"
        });
        for h in &route.custom_headers {
            hasher.update(format!("{:?}:{}:{}", h.direction, h.name, h.value).as_bytes());
        }
    }
    format!("{:x}", hasher.finalize())
}

/// Computes a deterministic SHA-256 hex digest for a raw Caddyfile or Caddy JSON payload.
#[must_use]
pub fn compute_raw_payload_hash(source_format: &str, raw_content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_format.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(raw_content.trim().as_bytes());
    format!("{:x}", hasher.finalize())
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caddy::admin_client::MockCaddyAdminClient;
    use locops_core::domain::HeaderRule;
    use std::sync::Arc;

    #[test]
    fn test_parser_extracts_caddyfile_reverse_proxy_and_preserves_directives() {
        let parser = CaddyConfigParser::new();
        let caddyfile = r#"
            # Global options
            {
                debug
            }

            api.locops.local {
                reverse_proxy 127.0.0.1:3000
                tls internal
                header Strict-Transport-Security "max-age=31536000;"
            }

            web.locops.local:8080 {
                reverse_proxy 127.0.0.1:5173
                encode gzip
            }
        "#;

        let (routes, preserved, diagnostics) = parser.parse_caddyfile(caddyfile);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].domain.to_string(), "api.locops.local");
        assert_eq!(routes[0].target.address(), "127.0.0.1:3000");
        assert_eq!(routes[0].tls_mode, TlsMode::InternalCa);

        assert_eq!(routes[1].domain.to_string(), "web.locops.local");
        assert_eq!(routes[1].target.address(), "127.0.0.1:5173");
        assert_eq!(routes[1].tls_mode, TlsMode::Auto);

        // Verify unknown directives were preserved!
        assert!(preserved.iter().any(|d| d.contains("debug")));
        assert!(preserved
            .iter()
            .any(|d| d.contains("Strict-Transport-Security")));
        assert!(preserved.iter().any(|d| d.contains("encode gzip")));
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn test_generator_renders_clean_caddyfile() {
        let generator = CaddyConfigGenerator::new();
        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("app.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
            TlsMode::InternalCa,
            1000,
        )
        .with_options(
            true,
            vec![HeaderRule::new("X-Custom", "Val", HeaderDirection::Request)],
        );
        route.status = RouteStatus::Active;

        let rendered = generator.generate_caddyfile(&[route], &["debug".to_string()]);
        assert!(rendered.contains("debug"));
        assert!(rendered.contains("app.local {"));
        assert!(rendered.contains("reverse_proxy 127.0.0.1:4000 {"));
        assert!(rendered.contains("header_up X-Custom \"Val\""));
        assert!(rendered.contains("tls internal"));
    }

    #[test]
    fn test_generator_renders_auto_tls_caddyfile() {
        let generator = CaddyConfigGenerator::new();
        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("example.com").unwrap(),
            UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
            TlsMode::Auto,
            1000,
        );
        route.status = RouteStatus::Active;

        let rendered = generator.generate_caddyfile(&[route], &[]);
        assert!(rendered.contains("example.com {"));
        assert!(rendered.contains("reverse_proxy 127.0.0.1:4000"));
        assert!(!rendered.contains("tls internal"));
        assert!(!rendered.contains("tls off"));
    }

    #[test]
    fn test_validator_detects_duplicate_domain_and_invalid_port() {
        let validator = CaddyConfigValidator::new();
        let mut r1 = Route::new(
            ProjectId::new(),
            DomainName::parse("dup.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:3000").unwrap(),
            TlsMode::InternalCa,
            1000,
        );
        r1.status = RouteStatus::Active;
        let mut r2 = Route::new(
            ProjectId::new(),
            DomainName::parse("dup.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
            TlsMode::InternalCa,
            1000,
        );
        r2.status = RouteStatus::Active;

        let outcome = validator.validate(&[r1, r2], None).expect("validate");
        assert!(!outcome.is_valid);
        assert!(outcome.diagnostics[0].contains("Duplicate domain"));

        // Deserialized zero-port route exercises validator's structural port check
        let mut zero_port_json = serde_json::to_value(Route::new(
            ProjectId::new(),
            DomainName::parse("zero.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:3000").unwrap(),
            TlsMode::Disabled,
            1000,
        ))
        .unwrap();
        zero_port_json["target"]["port"] = serde_json::json!(0);
        let zero_port_route: Route = serde_json::from_value(zero_port_json).unwrap();
        let outcome_zero = validator
            .validate(&[zero_port_route], None)
            .expect("validate");
        assert!(!outcome_zero.is_valid);
        assert!(outcome_zero
            .diagnostics
            .iter()
            .any(|d| d.contains("port 0")));
    }

    #[test]
    fn test_generator_custom_cert_and_disabled_tls() {
        let generator = CaddyConfigGenerator::new();
        let mut custom_route = Route::new(
            ProjectId::new(),
            DomainName::parse("secure.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
            TlsMode::CustomCert,
            1000,
        );
        custom_route.status = RouteStatus::Active;

        let mut plain_route = Route::new(
            ProjectId::new(),
            DomainName::parse("plain.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8081").unwrap(),
            TlsMode::Disabled,
            1000,
        );
        plain_route.status = RouteStatus::Active;

        let mut custom_certs = HashMap::new();
        custom_certs.insert(
            "secure.local".to_string(),
            (
                "/certs/secure.crt".to_string(),
                "/runtime-tls/secure.key".to_string(),
            ),
        );
        let preserved = vec![
            "@site(secure.local):tls /old/cert.pem /old/key.pem".to_string(),
            "@site(secure.local):encode gzip".to_string(),
        ];

        let rendered = generator.generate_caddyfile_with_custom_certs(
            &[custom_route, plain_route],
            &preserved,
            &custom_certs,
        );

        assert!(rendered.contains("tls \"/certs/secure.crt\" \"/runtime-tls/secure.key\""));
        assert!(!rendered.contains("/old/cert.pem"));
        assert!(rendered.contains("encode gzip"));
        assert!(rendered.contains("http://plain.local {"));
    }

    #[derive(Debug)]
    struct ScriptedAdminClient {
        load_responses: parking_lot::Mutex<std::collections::VecDeque<Result<(), AppError>>>,
        loaded_bodies: parking_lot::Mutex<Vec<String>>,
    }

    impl ScriptedAdminClient {
        fn new(responses: Vec<Result<(), AppError>>) -> Self {
            Self {
                load_responses: parking_lot::Mutex::new(responses.into()),
                loaded_bodies: parking_lot::Mutex::new(Vec::new()),
            }
        }
    }

    impl crate::caddy::admin_client::CaddyAdminClientPort for ScriptedAdminClient {
        fn probe_admin_api(
            &self,
            endpoint: &str,
            _timeout_ms: u64,
        ) -> locops_core::domain::AdminApiStatus {
            locops_core::domain::AdminApiStatus::Reachable {
                endpoint: endpoint.to_string(),
            }
        }

        fn get_active_config_json(
            &self,
            _endpoint: &str,
            _timeout_ms: u64,
        ) -> Result<Option<String>, AppError> {
            Ok(None)
        }

        fn load_config(
            &self,
            _endpoint: &str,
            body: &str,
            _content_type: &str,
            _timeout_ms: u64,
        ) -> Result<(), AppError> {
            self.loaded_bodies.lock().push(body.to_string());
            self.load_responses
                .lock()
                .pop_front()
                .unwrap_or_else(|| Err(AppError::gateway("unexpected extra /load call")))
        }

        fn adapt_caddyfile(
            &self,
            _endpoint: &str,
            _caddyfile: &str,
            _timeout_ms: u64,
        ) -> Result<String, AppError> {
            Err(AppError::platform("adapt unused in scripted test"))
        }

        fn get_pki_ca(
            &self,
            _endpoint: &str,
            _ca_id: &str,
            _timeout_ms: u64,
        ) -> Result<crate::caddy::admin_client::CaddyPkiCaResponse, AppError> {
            Err(AppError::gateway("unused in test"))
        }

        fn get_pki_ca_certificates(
            &self,
            _endpoint: &str,
            _ca_id: &str,
            _timeout_ms: u64,
        ) -> Result<String, AppError> {
            Err(AppError::gateway("unused in test"))
        }
    }

    #[test]
    fn test_service_apply_load_failure_triggers_successful_auto_rollback() {
        let client = Arc::new(ScriptedAdminClient::new(vec![
            Err(AppError::gateway("syntax error in candidate")),
            Ok(()),
        ]));
        let service = CaddyConfigService::new(client.clone());

        let mut history = Vec::new();
        let mut active = GatewayConfigSnapshot {
            id: "snap-initial".to_string(),
            timestamp_epoch_s: 100,
            routes: Vec::new(),
            config_hash: "hash0".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("fail.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
            TlsMode::InternalCa,
            1000,
        );
        route.status = RouteStatus::Active;

        let outcome = service
            .apply(
                &[route],
                &[],
                "http://127.0.0.1:2019",
                None,
                &mut history,
                &mut active,
            )
            .expect("auto-rollback should return Ok(ApplyOutcome::failure)");

        assert!(!outcome.applied);
        assert!(outcome.message.contains("Automatically rolled back"));
        assert!(history.is_empty());
        assert_eq!(active.id, "snap-initial");
        assert_eq!(client.loaded_bodies.lock().len(), 2);
    }

    #[test]
    fn test_service_apply_load_and_rollback_both_fail_returns_err() {
        let client = Arc::new(ScriptedAdminClient::new(vec![
            Err(AppError::gateway("candidate rejected")),
            Err(AppError::gateway("caddy crashed during rollback")),
        ]));
        let service = CaddyConfigService::new(client);

        let mut history = Vec::new();
        let mut active = GatewayConfigSnapshot {
            id: "snap-initial".to_string(),
            timestamp_epoch_s: 100,
            routes: Vec::new(),
            config_hash: "hash0".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("broken.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
            TlsMode::InternalCa,
            1000,
        );
        route.status = RouteStatus::Active;

        let err = service
            .apply(
                &[route],
                &[],
                "http://127.0.0.1:2019",
                None,
                &mut history,
                &mut active,
            )
            .expect_err("double failure must return distinct Err");

        assert!(err.to_string().contains("automatic rollback"));
        assert!(history.is_empty());
        assert_eq!(active.id, "snap-initial");
    }

    #[test]
    fn test_service_apply_and_rollback_workflow() {
        let mock_client = Arc::new(MockCaddyAdminClient::reachable(Some("{}")));
        let service = CaddyConfigService::new(mock_client.clone());

        let mut history = Vec::new();
        let mut active = GatewayConfigSnapshot {
            id: "snap-initial".to_string(),
            timestamp_epoch_s: 100,
            routes: Vec::new(),
            config_hash: "hash0".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("test.local").unwrap(),
            UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
            TlsMode::InternalCa,
            1000,
        );
        route.status = RouteStatus::Active;

        // 1. Apply
        let outcome = service
            .apply(
                std::slice::from_ref(&route),
                &[],
                "http://127.0.0.1:2019",
                None,
                &mut history,
                &mut active,
            )
            .expect("apply");

        assert!(outcome.applied);
        assert_eq!(outcome.active_routes_count, 1);
        assert_eq!(active.routes.len(), 1);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, "snap-initial");

        // 2. Rollback
        let rb = service
            .rollback(
                "http://127.0.0.1:2019",
                None,
                &[],
                &mut history,
                &mut active,
            )
            .expect("rollback");

        assert!(rb.restored);
        assert_eq!(rb.restored_snapshot_id, "snap-initial");
        assert_eq!(active.routes.len(), 0);
    }

    #[test]
    fn test_convert_config_format_roundtrip_and_lossy_warning() {
        let admin = Arc::new(MockCaddyAdminClient::unreachable("offline test"));
        let service = CaddyConfigService::new(admin);

        let caddyfile = "app.localhost {\n    reverse_proxy 127.0.0.1:4000\n    tls internal\n}\n";
        let to_json = service
            .convert_config_format(
                caddyfile,
                CaddyConfigSourceFormat::Caddyfile,
                CaddyConfigSourceFormat::Json,
                "http://127.0.0.1:2019",
                None,
            )
            .expect("convert caddyfile -> json offline");
        assert_eq!(to_json.target_format, CaddyConfigSourceFormat::Json);
        assert!(to_json.used_offline_fallback);
        assert!(to_json.converted_content.contains("app.localhost"));
        assert!(to_json.converted_content.contains("127.0.0.1:4000"));

        // Lossy JSON with custom top-level storage block must emit warnings instead of silent drop
        let complex_json = r#"{
            "storage": { "module": "file_system" },
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "listen": [":80", ":443"],
                            "routes": [{
                                "match": [{ "host": ["api.localhost"] }],
                                "handle": [{
                                    "handler": "reverse_proxy",
                                    "upstreams": [{ "dial": "127.0.0.1:8080" }]
                                }]
                            }]
                        }
                    }
                }
            }
        }"#;
        let to_caddy = service
            .convert_config_format(
                complex_json,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                "http://127.0.0.1:2019",
                None,
            )
            .expect("convert json -> caddyfile");
        assert_eq!(to_caddy.target_format, CaddyConfigSourceFormat::Caddyfile);
        assert!(to_caddy.has_lossy_blocks);
        assert!(!to_caddy.warnings.is_empty());
        assert!(to_caddy.converted_content.contains("api.localhost"));

        let wire = serde_json::to_value(&to_caddy).expect("serialize ConfigConversionResult");
        assert!(wire.get("converted_content").is_some());
        assert_eq!(wire["target_format"], "caddyfile");
        assert_eq!(wire["has_lossy_blocks"], true);
        assert!(wire.get("used_offline_fallback").is_some());
        assert_eq!(wire["used_offline_fallback"], false);
        assert!(wire.get("convertedContent").is_none());
    }

    #[test]
    fn test_complex_caddyfile_json_bidirectional_converter() {
        let admin = Arc::new(MockCaddyAdminClient::unreachable("offline test"));
        let service = CaddyConfigService::new(admin);

        let complex_caddyfile = r#"
{
    admin 127.0.0.1:2019
    email dev@locops.test
}

(cors_headers) {
    header Access-Control-Allow-Origin "*"
}

:8080 {
    root * /var/www/static
    encode gzip zstd
    file_server browse
}

api.local, admin.local {
    tls internal
    import cors_headers
    @health path /health
    handle @health {
        respond "ok" 200
    }
    handle_path /v1* {
        reverse_proxy 127.0.0.1:3001 127.0.0.1:3002 {
            lb_policy round_robin
            health_uri /ping
            header_up X-Real-IP "127.0.0.1"
            transport http {
                tls_insecure_skip_verify
            }
        }
    }
    redir /legacy /v1 permanent
}
"#;

        let json_res = service
            .convert_config_format(
                complex_caddyfile,
                CaddyConfigSourceFormat::Caddyfile,
                CaddyConfigSourceFormat::Json,
                "http://127.0.0.1:2019",
                None,
            )
            .expect("convert complex caddyfile -> json");
        assert!(json_res.used_offline_fallback);
        assert!(
            !json_res.has_lossy_blocks,
            "warnings: {:?}",
            json_res.warnings
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json_res.converted_content).expect("valid JSON");
        assert!(parsed["apps"]["http"]["servers"]["locops"].is_object());
        assert!(parsed["apps"]["http"]["servers"]["srv1"].is_object());
        assert!(json_res.converted_content.contains("127.0.0.1:3002"));
        assert!(json_res.converted_content.contains("insecure_skip_verify"));
        assert!(json_res
            .converted_content
            .contains("Access-Control-Allow-Origin"));

        let back_to_caddy = service
            .convert_config_format(
                &json_res.converted_content,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                "http://127.0.0.1:2019",
                None,
            )
            .expect("convert complex json -> caddyfile");
        assert!(!back_to_caddy.used_offline_fallback);
        assert!(
            !back_to_caddy.has_lossy_blocks,
            "warnings: {:?}",
            back_to_caddy.warnings
        );
        assert!(back_to_caddy
            .converted_content
            .contains("127.0.0.1:3001 127.0.0.1:3002"));
        assert!(back_to_caddy
            .converted_content
            .contains("lb_policy round_robin"));
        assert!(back_to_caddy
            .converted_content
            .contains("tls_insecure_skip_verify"));
        assert!(back_to_caddy
            .converted_content
            .contains("file_server browse"));
        assert!(back_to_caddy.converted_content.contains("tls internal"));
    }

    #[test]
    fn test_generator_custom_cert_normalizes_windows_backslashes() {
        let generator = CaddyConfigGenerator::new();
        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("test.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
            TlsMode::CustomCert,
            0,
        );
        route.status = RouteStatus::Active;
        let mut certs = HashMap::new();
        certs.insert(
            "test.localhost".to_string(),
            (
                r"C:\Users\Dev\AppData\Local\LocOps\certs\test.pem".to_string(),
                r"\\?\C:\Users\Dev\AppData\Local\LocOps\runtime-tls\id.key".to_string(),
            ),
        );

        let caddyfile = generator.generate_caddyfile_with_custom_certs(&[route], &[], &certs);
        assert!(caddyfile.contains(
            r#"tls "C:/Users/Dev/AppData/Local/LocOps/certs/test.pem" "C:/Users/Dev/AppData/Local/LocOps/runtime-tls/id.key""#
        ));
    }

    #[test]
    fn test_generate_caddy_json_with_pem_and_redaction() {
        let mut r1 = Route::new(
            ProjectId::new(),
            DomainName::parse("a.test.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
            TlsMode::CustomCert,
            0,
        );
        r1.status = RouteStatus::Active;

        let mut r2 = Route::new(
            ProjectId::new(),
            DomainName::parse("b.test.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8081").unwrap(),
            TlsMode::CustomCert,
            0,
        );
        r2.status = RouteStatus::Active;

        let mut r_internal = Route::new(
            ProjectId::new(),
            DomainName::parse("c.internal.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8082").unwrap(),
            TlsMode::InternalCa,
            0,
        );
        r_internal.status = RouteStatus::Active;

        let pair = CustomTlsPemPair {
            cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET_KEY\n-----END PRIVATE KEY-----"
                .to_string(),
        };
        let mut pems = HashMap::new();
        pems.insert("a.test.localhost".to_string(), pair.clone());
        pems.insert("b.test.localhost".to_string(), pair);

        let rendered = generate_caddy_json_with_pem(&[r2, r_internal, r1], &pems);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid caddy json");
        let load_pem = parsed["apps"]["tls"]["certificates"]["load_pem"]
            .as_array()
            .expect("load_pem array");
        assert_eq!(
            load_pem.len(),
            1,
            "identical PEM pair should be deduplicated"
        );
        assert_eq!(
            load_pem[0]["key"].as_str().unwrap(),
            "-----BEGIN PRIVATE KEY-----\nSECRET_KEY\n-----END PRIVATE KEY-----"
        );
        let policies = parsed["apps"]["tls"]["automation"]["policies"]
            .as_array()
            .expect("automation policies");
        assert_eq!(
            policies[0]["subjects"].as_array().unwrap(),
            &[serde_json::json!("c.internal.localhost")]
        );

        let redacted = redact_caddy_json_secrets(&rendered);
        assert!(!redacted.contains("SECRET_KEY"));
        let redacted_val: serde_json::Value =
            serde_json::from_str(&redacted).expect("valid redacted json");
        assert_eq!(
            redacted_val["apps"]["tls"]["certificates"]["load_pem"][0]["key"]
                .as_str()
                .unwrap(),
            "[REDACTED]"
        );
        assert!(
            redacted_val["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
    }

    #[test]
    fn test_service_apply_with_custom_cert_pems_uses_json_load_and_inspect_redacts() {
        let client = Arc::new(crate::caddy::admin_client::MockCaddyAdminClient::reachable(
            None,
        ));
        let service = CaddyConfigService::new(client.clone());

        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("custom.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
            TlsMode::CustomCert,
            0,
        );
        route.status = RouteStatus::Active;

        let mut pems = HashMap::new();
        pems.insert(
            "custom.localhost".to_string(),
            CustomTlsPemPair {
                cert_pem: "CERT_PEM".to_string(),
                key_pem: "SUPER_SECRET_PEM_KEY".to_string(),
            },
        );

        let mut history = Vec::new();
        let mut active = GatewayConfigSnapshot {
            id: "snap-init".to_string(),
            timestamp_epoch_s: 0,
            routes: Vec::new(),
            config_hash: "init".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let outcome = service
            .apply_with_custom_cert_pems(
                &[route],
                &[],
                &pems,
                DEFAULT_ADMIN_ENDPOINT,
                None,
                &mut history,
                &mut active,
            )
            .expect("apply_with_custom_cert_pems");
        assert!(outcome.applied);

        let loaded = client.get_loaded_configs();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].1, "application/json");
        assert!(loaded[0].0.contains("load_pem"));
        assert!(loaded[0].0.contains("SUPER_SECRET_PEM_KEY"));

        let inspect_client = Arc::new(crate::caddy::admin_client::MockCaddyAdminClient::reachable(
            Some(&loaded[0].0),
        ));
        let inspect_service = CaddyConfigService::new(inspect_client);
        let inspection = inspect_service
            .inspect(Some(DEFAULT_ADMIN_ENDPOINT), None)
            .expect("inspect active json");
        assert_eq!(inspection.format, CaddyConfigSourceFormat::Json);
        let raw = inspection.raw_content.expect("raw_content");
        assert!(!raw.contains("SUPER_SECRET_PEM_KEY"));
        assert!(raw.contains("[REDACTED]"));
        assert!(raw.contains("custom.localhost"));
    }

    #[test]
    fn test_parse_caddyfile_extracts_reverse_proxy_headers_without_stray_braces_or_unmanaged_tls() {
        let parser = CaddyConfigParser::new();
        let caddyfile = "\
custom.localhost {
    reverse_proxy 127.0.0.1:4000 {
        header_up Authorization \"Bearer SECRET_HEADER_TOKEN\"
        header_down X-Public \"visible\"
    }
    tls \"C:/certs/uuid-1.crt\" \"C:/runtime/uuid-1.key\"
}
";
        let (routes, preserved, diagnostics) = parser.parse_caddyfile(caddyfile);
        assert!(diagnostics.is_empty());
        assert!(
            preserved.is_empty(),
            "Managed headers/tls and braces must not leak into preserved_directives: {preserved:?}"
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].tls_mode, TlsMode::CustomCert);
        assert_eq!(routes[0].custom_headers.len(), 2);
        assert_eq!(routes[0].custom_headers[0].name, "Authorization");
        assert_eq!(
            routes[0].custom_headers[0].value,
            "Bearer SECRET_HEADER_TOKEN"
        );
        assert_eq!(
            routes[0].custom_headers[0].direction,
            HeaderDirection::Request
        );
        assert_eq!(routes[0].custom_headers[1].name, "X-Public");
        assert_eq!(routes[0].custom_headers[1].value, "visible");
        assert_eq!(
            routes[0].custom_headers[1].direction,
            HeaderDirection::Response
        );
    }

    #[test]
    fn test_parse_caddy_json_detects_tls_modes_and_redact_hides_http_headers() {
        let json_payload = serde_json::json!({
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "listen": [":80", ":443"],
                            "automatic_https": { "skip": ["plain.localhost"] },
                            "routes": [
                                {
                                    "match": [{ "host": ["custom.localhost"] }],
                                    "handle": [{
                                        "handler": "subroute",
                                        "routes": [{
                                            "handle": [{
                                                "handler": "reverse_proxy",
                                                "upstreams": [{ "dial": "127.0.0.1:3001" }],
                                                "headers": {
                                                    "request": {
                                                        "set": {
                                                            "Authorization": ["Bearer JSON_SECRET"],
                                                            "X-App": ["public-tag"]
                                                        }
                                                    }
                                                }
                                            }]
                                        }]
                                    }]
                                },
                                {
                                    "match": [{ "host": ["internal.localhost"] }],
                                    "handle": [{
                                        "handler": "reverse_proxy",
                                        "upstreams": [{ "dial": "127.0.0.1:3002" }]
                                    }]
                                },
                                {
                                    "match": [{ "host": ["plain.localhost"] }],
                                    "handle": [{
                                        "handler": "reverse_proxy",
                                        "upstreams": [{ "dial": "127.0.0.1:3003" }]
                                    }]
                                }
                            ]
                        }
                    }
                },
                "tls": {
                    "certificates": {
                        "load_pem": [{
                            "certificate": "PUBLIC_CERT",
                            "key": "PRIVATE_KEY_SECRET"
                        }]
                    },
                    "automation": {
                        "policies": [{
                            "subjects": ["internal.localhost"],
                            "issuers": [{ "module": "internal" }]
                        }]
                    }
                }
            }
        });

        let raw_json = serde_json::to_string_pretty(&json_payload).unwrap();
        let redacted = redact_caddy_json_secrets(&raw_json);
        assert!(!redacted.contains("PRIVATE_KEY_SECRET"));
        assert!(!redacted.contains("JSON_SECRET"));
        assert!(redacted.contains("public-tag"));

        let parser = CaddyConfigParser::new();
        let (routes, _, diags) = parser.parse_caddy_json(&redacted);
        assert!(diags.is_empty());
        assert_eq!(routes.len(), 3);
        let custom = routes
            .iter()
            .find(|r| r.domain.as_str() == "custom.localhost")
            .unwrap();
        let internal = routes
            .iter()
            .find(|r| r.domain.as_str() == "internal.localhost")
            .unwrap();
        let plain = routes
            .iter()
            .find(|r| r.domain.as_str() == "plain.localhost")
            .unwrap();
        assert_eq!(custom.tls_mode, TlsMode::CustomCert);
        assert_eq!(internal.tls_mode, TlsMode::InternalCa);
        assert_eq!(plain.tls_mode, TlsMode::Disabled);
        assert!(custom
            .custom_headers
            .iter()
            .any(|h| h.name == "Authorization" && h.value == "[REDACTED]"));
        assert!(custom
            .custom_headers
            .iter()
            .any(|h| h.name == "X-App" && h.value == "public-tag"));
    }

    #[test]
    fn test_convert_custom_certs_dedup_uuid_hints_and_load_pem_warnings() {
        let admin = Arc::new(MockCaddyAdminClient::unreachable("offline"));
        let service = CaddyConfigService::new(admin);

        // 1. Two routes sharing one SAN cert -> Caddyfile->JSON offline deduplicates load_files
        let caddyfile = "\
a.local {
    reverse_proxy 127.0.0.1:4001
    tls \"C:/certs/uuid-shared.crt\" \"C:/runtime/uuid-shared.key\"
}
b.local {
    reverse_proxy 127.0.0.1:4002
    tls \"C:/certs/uuid-shared.crt\" \"C:/runtime/uuid-shared.key\"
}
";
        let to_json = service
            .convert_config_format(
                caddyfile,
                CaddyConfigSourceFormat::Caddyfile,
                CaddyConfigSourceFormat::Json,
                DEFAULT_ADMIN_ENDPOINT,
                None,
            )
            .expect("caddyfile -> json");
        let parsed: serde_json::Value = serde_json::from_str(&to_json.converted_content).unwrap();
        let load_files = parsed["apps"]["tls"]["certificates"]["load_files"]
            .as_array()
            .expect("load_files array");
        assert_eq!(
            load_files.len(),
            1,
            "duplicate cert+key pairs must deduplicate"
        );

        // 2. JSON with UUID load_files + domain_cert_hints reconstructs tls directives cleanly
        let mut hints = HashMap::new();
        hints.insert(
            "a.local".to_string(),
            (
                "C:/certs/uuid-shared.crt".to_string(),
                "C:/runtime/uuid-shared.key".to_string(),
            ),
        );
        hints.insert(
            "b.local".to_string(),
            (
                "C:/certs/uuid-shared.crt".to_string(),
                "C:/runtime/uuid-shared.key".to_string(),
            ),
        );
        let back = service
            .convert_config_format_with_cert_hints(
                &to_json.converted_content,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                DEFAULT_ADMIN_ENDPOINT,
                None,
                &hints,
            )
            .expect("json -> caddyfile with hints");
        assert!(!back.has_lossy_blocks, "warnings: {:?}", back.warnings);
        assert!(back
            .converted_content
            .contains(r#"tls "C:/certs/uuid-shared.crt" "C:/runtime/uuid-shared.key""#));

        // 3. Single HTTPS site + single load_files cert without hints uses 1-to-1 fallback
        let single_json = r#"{
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "listen": [":80", ":443"],
                            "routes": [{
                                "match": [{ "host": ["solo.local"] }],
                                "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "127.0.0.1:5000" }] }]
                            }]
                        }
                    }
                },
                "tls": {
                    "certificates": {
                        "load_files": [{ "certificate": "/certs/uuid-99.crt", "key": "/tls/uuid-99.key" }]
                    }
                }
            }
        }"#;
        let single_caddy = service
            .convert_config_format(
                single_json,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                DEFAULT_ADMIN_ENDPOINT,
                None,
            )
            .expect("1-to-1 fallback");
        assert!(!single_caddy.has_lossy_blocks);
        assert!(single_caddy
            .converted_content
            .contains(r#"tls "/certs/uuid-99.crt" "/tls/uuid-99.key""#));

        // 4. load_pem without hints emits explicit lossy warning instead of silent drop
        let pem_json = r#"{
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "listen": [":80", ":443"],
                            "routes": [{
                                "match": [{ "host": ["pem.local"] }],
                                "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "127.0.0.1:5000" }] }]
                            }]
                        }
                    }
                },
                "tls": {
                    "certificates": {
                        "load_pem": [{ "certificate": "PEM", "key": "[REDACTED]" }]
                    }
                }
            }
        }"#;
        let pem_no_hints = service
            .convert_config_format(
                pem_json,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                DEFAULT_ADMIN_ENDPOINT,
                None,
            )
            .expect("load_pem without hints");
        assert!(pem_no_hints.has_lossy_blocks);
        assert!(!pem_no_hints.warnings.is_empty());

        let mut pem_hints = HashMap::new();
        pem_hints.insert(
            "pem.local".to_string(),
            (
                "C:/certs/pem-cert.crt".to_string(),
                "C:/tls/pem-cert.key".to_string(),
            ),
        );
        let pem_with_hints = service
            .convert_config_format_with_cert_hints(
                pem_json,
                CaddyConfigSourceFormat::Json,
                CaddyConfigSourceFormat::Caddyfile,
                DEFAULT_ADMIN_ENDPOINT,
                None,
                &pem_hints,
            )
            .expect("load_pem with hints");
        assert!(!pem_with_hints.has_lossy_blocks);
        assert!(pem_with_hints
            .converted_content
            .contains(r#"tls "C:/certs/pem-cert.crt" "C:/tls/pem-cert.key""#));
    }

    #[test]
    fn test_validator_and_generator_reject_header_and_upstream_injection() {
        let project_id = ProjectId::new();
        let domain = DomainName::parse("inject-guard.localhost").unwrap();
        let target = UpstreamTarget::new("127.0.0.1", 8080).unwrap();

        let mut bad_route =
            Route::new(project_id, domain.clone(), target, TlsMode::InternalCa, 100);
        bad_route.custom_headers = vec![
            HeaderRule::new(
                "X-Bad",
                "val\n    respond \"injected\" 200",
                HeaderDirection::Request,
            ),
            HeaderRule::new("X-Safe", "clean-value", HeaderDirection::Request),
        ];

        let validator = CaddyConfigValidator::new();
        let outcome = validator
            .validate(&[bad_route.clone()], None)
            .expect("validate outcome");
        assert!(
            !outcome.is_valid,
            "injected header value must fail validation"
        );

        let generator = CaddyConfigGenerator::new();
        let rendered = generator.generate_caddyfile(&[bad_route], &[]);
        assert!(
            !rendered.contains("respond \"injected\""),
            "generator must never emit injected Caddyfile directives"
        );
        assert!(
            rendered.contains("header_up X-Safe \"clean-value\""),
            "safe header should still render cleanly"
        );
    }

    #[test]
    fn test_preserves_non_default_active_admin_listen_on_reload() {
        let bare = "app.localhost {\n    reverse_proxy 127.0.0.1:3000\n}\n";
        let injected = ensure_caddyfile_preserves_admin_listen(bare, Some("127.0.0.1:2019"));
        assert!(injected.starts_with("{\n    admin 127.0.0.1:2019\n}\n\napp.localhost"));

        let with_global = "# header\n{\n    local_certs\n}\n\napp.localhost {\n    reverse_proxy 127.0.0.1:3000\n}\n";
        let merged = ensure_caddyfile_preserves_admin_listen(with_global, Some("127.0.0.1:2019"));
        assert!(merged.contains("{\n    admin 127.0.0.1:2019\n    local_certs\n}"));

        let with_explicit_admin =
            "{\n    admin localhost:2025\n}\n\napp.localhost {\n    respond 200\n}\n";
        assert_eq!(
            ensure_caddyfile_preserves_admin_listen(with_explicit_admin, Some("127.0.0.1:2019")),
            with_explicit_admin
        );

        let json_no_admin = r#"{"apps":{"http":{}}}"#;
        let json_out = ensure_json_preserves_admin_listen(json_no_admin, Some("127.0.0.1:2019"));
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["admin"]["listen"], "127.0.0.1:2019");

        // End-to-end check: live Caddy reporting 127.0.0.1:2019 causes CaddyConfigService::apply
        // to send `admin 127.0.0.1:2019` cleanly to POST /load.
        let mock_client = Arc::new(MockCaddyAdminClient::reachable(Some(
            r#"{"admin":{"listen":"127.0.0.1:2019"},"apps":{}}"#,
        )));
        let service = CaddyConfigService::new(mock_client.clone());
        let route = Route::new(
            ProjectId::new(),
            DomainName::parse("app.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::InternalCa,
            100,
        );
        let mut history = Vec::new();
        let mut active = GatewayConfigSnapshot {
            id: "snap-initial".to_string(),
            timestamp_epoch_s: 100,
            routes: Vec::new(),
            config_hash: "hash0".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        };
        let outcome = service
            .apply(
                &[route],
                &[],
                DEFAULT_ADMIN_ENDPOINT,
                None,
                &mut history,
                &mut active,
            )
            .expect("apply ok");
        assert!(outcome.applied);
        let loaded = mock_client.get_loaded_configs();
        assert_eq!(loaded.len(), 1);
        assert!(
            loaded[0].0.contains("admin 127.0.0.1:2019"),
            "POST /load must preserve live non-default admin.listen: {}",
            loaded[0].0
        );
    }

    #[test]
    fn test_admin_listen_policy_rejects_non_loopback_and_allows_loopback() {
        let mock_client = Arc::new(MockCaddyAdminClient::reachable(None));
        let service = CaddyConfigService::new(mock_client);

        for bad in [
            "0.0.0.0:2019",
            ":2019",
            "[::]:2019",
            "192.168.1.5:2019",
            "unix//tmp/c.sock",
        ] {
            let cf = format!("{{\n    admin {bad}\n}}\n\napp.localhost {{\n    respond 200\n}}\n");
            let json_cfg = format!(r#"{{"admin":{{"listen":"{bad}"}},"apps":{{"http":{{}}}}}}"#);

            assert!(
                service
                    .apply_raw_config_payload(
                        &cf,
                        CaddyConfigSourceFormat::Caddyfile,
                        None,
                        DEFAULT_ADMIN_ENDPOINT
                    )
                    .is_err(),
                "Caddyfile admin {bad} must be rejected on raw apply"
            );
            assert!(
                service
                    .apply_raw_config_payload(
                        &json_cfg,
                        CaddyConfigSourceFormat::Json,
                        None,
                        DEFAULT_ADMIN_ENDPOINT
                    )
                    .is_err(),
                "JSON admin {bad} must be rejected on raw apply"
            );

            let preview_cf = service
                .preview_import(&cf, CaddyConfigSourceFormat::Caddyfile)
                .unwrap();
            assert!(!preview_cf.validation.is_valid);

            let preview_json = service
                .preview_import(&json_cfg, CaddyConfigSourceFormat::Json)
                .unwrap();
            assert!(!preview_json.validation.is_valid);

            assert!(service
                .convert_config_format(
                    &cf,
                    CaddyConfigSourceFormat::Caddyfile,
                    CaddyConfigSourceFormat::Json,
                    DEFAULT_ADMIN_ENDPOINT,
                    None
                )
                .is_err());
        }

        for ok in ["127.0.0.1:2019", "[::1]:2019", "localhost:2019"] {
            let cf = format!("{{\n    admin {ok}\n}}\n\napp.localhost {{\n    respond 200\n}}\n");
            let json_cfg = format!(r#"{{"admin":{{"listen":"{ok}"}},"apps":{{"http":{{}}}}}}"#);
            assert!(service
                .apply_raw_config_payload(
                    &cf,
                    CaddyConfigSourceFormat::Caddyfile,
                    None,
                    DEFAULT_ADMIN_ENDPOINT
                )
                .is_ok());
            assert!(service
                .apply_raw_config_payload(
                    &json_cfg,
                    CaddyConfigSourceFormat::Json,
                    None,
                    DEFAULT_ADMIN_ENDPOINT
                )
                .is_ok());
            assert!(
                service
                    .preview_import(&cf, CaddyConfigSourceFormat::Caddyfile)
                    .unwrap()
                    .validation
                    .is_valid
            );
        }

        let off_cf = "{\n    admin off\n}\n\napp.localhost {\n    respond 200\n}\n";
        assert!(service
            .apply_raw_config_payload(
                off_cf,
                CaddyConfigSourceFormat::Caddyfile,
                None,
                DEFAULT_ADMIN_ENDPOINT
            )
            .is_ok());
    }

    #[test]
    fn test_private_temp_config_file_creates_and_cleans_up_on_drop() {
        let created_path = {
            let temp = PrivateTempConfigFile::create("locops-test", "caddyfile", b"secret-token")
                .expect("create private temp file");
            let path = temp.path().to_path_buf();
            assert!(path.exists());
            assert_eq!(std::fs::read(&path).unwrap(), b"secret-token");
            path
        };
        assert!(!created_path.exists());
    }
}
