use std::collections::HashSet;

use locops_core::current_epoch_s;
use locops_core::domain::{
    ConfigDiagnostic, DiagnosticSeverity, DomainError, DomainName, HeaderDirection, HeaderRule,
    ProjectId, Route, RouteStatus, TlsMode, UpstreamTarget,
};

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
        let mut current_websocket_support = true;
        let mut in_block = false;
        let mut block_depth: usize = 0;
        let mut reverse_proxy_depth: Option<usize> = None;
        let mut ws_block_depth: Option<usize> = None;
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
                        current_websocket_support = true;
                    }
                    reverse_proxy_depth = None;
                    ws_block_depth = None;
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
                                self.push_route_with_options(
                                    domain,
                                    upstream,
                                    current_tls_mode,
                                    current_websocket_support,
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
                    ws_block_depth = None;
                    current_domains.clear();
                    current_upstream = None;
                    current_headers.clear();
                    current_websocket_support = true;
                    continue;
                }

                if is_global_block {
                    preserved_directives.push(format!("@global: {trimmed}"));
                    continue;
                }

                if let Some(ws_depth) = ws_block_depth {
                    if block_depth < ws_depth {
                        ws_block_depth = None;
                    }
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
                if trimmed.starts_with("@locops_block_ws")
                    && open_braces > close_braces
                    && block_depth >= 2
                {
                    ws_block_depth = Some(block_depth);
                    current_websocket_support = false;
                } else if trimmed == "respond @locops_block_ws 403" {
                    current_websocket_support = false;
                } else if trimmed.starts_with("reverse_proxy") {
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
        self.push_route_with_options(
            domain_raw,
            upstream_raw,
            tls_mode,
            true,
            custom_headers,
            line,
            routes,
            diagnostics,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_route_with_options(
        &self,
        domain_raw: &str,
        upstream_raw: &str,
        tls_mode: TlsMode,
        websocket_support: bool,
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
        .with_options(websocket_support, custom_headers);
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
