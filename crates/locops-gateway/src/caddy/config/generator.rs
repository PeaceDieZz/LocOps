use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use locops_core::domain::{HeaderDirection, HeaderRule, Route, TlsMode};

use super::policy::{is_safe_loopback_admin_listen, CustomTlsPemPair};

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
            if !route.websocket_support {
                out.push_str("    @locops_block_ws {\n");
                out.push_str("        header Connection *Upgrade*\n");
                out.push_str("        header Upgrade websocket\n");
                out.push_str("    }\n");
                out.push_str("    respond @locops_block_ws 403\n");
            }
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

pub(super) fn collect_unique_load_pem_entries(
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
