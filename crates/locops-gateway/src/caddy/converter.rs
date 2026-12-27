//! Structured bidirectional Caddyfile <-> Caddy v2 JSON converter.
//!
//! Used natively for JSON -> Caddyfile formatting (since Caddy has no `/unadapt` endpoint)
//! and as a structured offline fallback for Caddyfile -> JSON when live `/adapt` or the Caddy
//! CLI binary is unavailable.

use std::collections::{BTreeMap, HashMap, HashSet};

use locops_core::domain::app_error::AppError;
use serde_json::{json, Map, Value};

const MAX_SNIPPET_IMPORT_DEPTH: usize = 8;
const MAX_CADDYFILE_BLOCK_DEPTH: usize = 32;
const MAX_SNIPPET_EXPANDED_ITEMS: usize = 4_096;
const MAX_JSON_SUBROUTE_DEPTH: usize = 32;

/// Sanitizes an arbitrary JSON-sourced Caddyfile token so it cannot inject newlines, comments,
/// braces, or extra directive tokens into generated Caddyfile output.
fn sanitize_caddy_token(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let needs_quotes = trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '{' | '}' | '#' | ';'));
    if needs_quotes {
        let escaped = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        trimmed.to_string()
    }
}

/// Escapes an arbitrary value placed inside a double-quoted Caddyfile string (`"..."`),
/// eliminating raw newlines/carriage returns and escaping backslashes and quotes.
fn escape_caddy_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            c if c.is_control() && c != '\t' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// Converts Caddy v2 JSON to readable Caddyfile syntax and collects lossy conversion warnings.
#[must_use]
pub fn convert_json_to_caddyfile(root: &Value) -> (String, Vec<String>) {
    convert_json_to_caddyfile_with_cert_hints(root, &HashMap::new())
}

fn normalize_cert_path_slashes(path: &str) -> String {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    trimmed.replace('\\', "/").replace('"', "\\\"")
}

/// Converts Caddy v2 JSON to readable Caddyfile syntax, using optional domain-to-(cert, key)
/// hints from LocOps certificate inventory to reconstruct `tls "<cert>" "<key>"` directives
/// when JSON uses `load_pem` or UUID-named `load_files`.
#[must_use]
pub fn convert_json_to_caddyfile_with_cert_hints(
    root: &Value,
    domain_cert_hints: &HashMap<String, (String, String)>,
) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(root_obj) = root.as_object() else {
        warnings.push("Root JSON value is not an object".to_string());
        return ("# Invalid Caddy JSON root\n".to_string(), warnings);
    };

    for key in root_obj.keys() {
        if key != "apps" && key != "admin" {
            warnings.push(format!(
                "Top-level JSON section '{key}' has no direct route equivalent in Caddyfile"
            ));
        }
    }

    let mut global_lines: Vec<String> = Vec::new();
    if let Some(admin_obj) = root_obj.get("admin").and_then(Value::as_object) {
        if let Some(listen) = admin_obj.get("listen").and_then(Value::as_str) {
            let safe_listen = sanitize_caddy_token(listen);
            if !safe_listen.is_empty() {
                global_lines.push(format!("admin {safe_listen}"));
            }
        } else if admin_obj.get("disabled").and_then(Value::as_bool) == Some(true) {
            global_lines.push("admin off".to_string());
        }
    }

    let mut internal_tls_hosts: HashSet<String> = HashSet::new();
    let mut acme_emails: Vec<String> = Vec::new();
    let mut custom_certs_by_index: Vec<(String, String)> = Vec::new();
    let mut load_pem_count: usize = 0;

    if let Some(apps_obj) = root_obj.get("apps").and_then(Value::as_object) {
        for (app_key, app_val) in apps_obj {
            match app_key.as_str() {
                "http" => {
                    if let Some(http_obj) = app_val.as_object() {
                        if let Some(hp) = http_obj.get("http_port").and_then(Value::as_u64) {
                            global_lines.push(format!("http_port {hp}"));
                        }
                        if let Some(sp) = http_obj.get("https_port").and_then(Value::as_u64) {
                            global_lines.push(format!("https_port {sp}"));
                        }
                    }
                }
                "tls" => {
                    load_pem_count += extract_tls_app_directives(
                        app_val,
                        &mut internal_tls_hosts,
                        &mut acme_emails,
                        &mut custom_certs_by_index,
                        &mut global_lines,
                    );
                }
                other => {
                    warnings.push(format!(
                        "Caddy app section 'apps.{other}' may not convert losslessly to Caddyfile"
                    ));
                }
            }
        }
    }

    if let Some(email) = acme_emails.first() {
        let safe_email = sanitize_caddy_token(email);
        if !safe_email.is_empty() {
            global_lines.push(format!("email {safe_email}"));
        }
    }

    let mut out = String::new();
    if !global_lines.is_empty() {
        out.push_str("{\n");
        for line in &global_lines {
            out.push_str("    ");
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("}\n\n");
    }

    let Some(servers) = root_obj
        .get("apps")
        .and_then(|a| a.get("http"))
        .and_then(|h| h.get("servers"))
        .and_then(Value::as_object)
    else {
        out.push_str(":80 {\n    respond \"LocOps Gateway Online (No active routes)\" 200\n}\n");
        return (out, warnings);
    };

    let mut emitted_any_site = false;
    let mut sorted_servers: Vec<(&String, &Value)> = servers.iter().collect();
    sorted_servers.sort_by_key(|(a, _)| *a);

    let hints_lower: HashMap<String, (String, String)> = domain_cert_hints
        .iter()
        .map(|(k, (cert, key))| {
            (
                k.to_ascii_lowercase(),
                (
                    normalize_cert_path_slashes(cert),
                    normalize_cert_path_slashes(key),
                ),
            )
        })
        .collect();

    let mut https_non_internal_count: usize = 0;
    for (_, srv_val) in &sorted_servers {
        let Some(srv_obj) = srv_val.as_object() else {
            continue;
        };
        let listen_ports: Vec<String> = srv_obj
            .get("listen")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let server_http_only = listen_ports == vec![":80".to_string()]
            || srv_obj
                .get("automatic_https")
                .and_then(|a| a.get("disable"))
                .and_then(Value::as_bool)
                == Some(true);
        if server_http_only {
            continue;
        }
        let skip_hosts: HashSet<String> = srv_obj
            .get("automatic_https")
            .and_then(|a| a.get("skip"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(srv_routes) = srv_obj.get("routes").and_then(Value::as_array) {
            for route_val in srv_routes {
                let raw_hosts = extract_route_hosts(route_val);
                if raw_hosts.is_empty() {
                    continue;
                }
                let all_skipped = raw_hosts
                    .iter()
                    .all(|h| skip_hosts.contains(&h.to_ascii_lowercase()));
                let is_internal = raw_hosts
                    .iter()
                    .any(|h| internal_tls_hosts.contains(&h.to_ascii_lowercase()));
                if !all_skipped && !is_internal {
                    https_non_internal_count += 1;
                }
            }
        }
    }

    let mut used_load_files: HashSet<usize> = HashSet::new();
    let mut matched_load_pem_count: usize = 0;

    for (srv_name, srv_val) in sorted_servers {
        let Some(srv_obj) = srv_val.as_object() else {
            warnings.push(format!("Server '{srv_name}' is not a JSON object"));
            continue;
        };

        for k in srv_obj.keys() {
            if k != "listen" && k != "routes" && k != "automatic_https" {
                warnings.push(format!(
                    "Server setting 'servers.{srv_name}.{k}' is not represented in generated Caddyfile"
                ));
            }
        }

        let listen_ports: Vec<String> = srv_obj
            .get("listen")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let custom_port_suffix = if listen_ports.len() == 1
            && listen_ports[0].starts_with(':')
            && listen_ports[0] != ":80"
            && listen_ports[0] != ":443"
        {
            Some(listen_ports[0].as_str())
        } else {
            None
        };

        let server_http_only = listen_ports == vec![":80".to_string()]
            || srv_obj
                .get("automatic_https")
                .and_then(|a| a.get("disable"))
                .and_then(Value::as_bool)
                == Some(true);

        let skip_hosts: HashSet<String> = srv_obj
            .get("automatic_https")
            .and_then(|a| a.get("skip"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let Some(srv_routes) = srv_obj.get("routes").and_then(Value::as_array) else {
            continue;
        };

        // Group consecutive routes that share identical host lists when emitting sites,
        // otherwise emit distinct site blocks in order.
        for route_val in srv_routes {
            let mut site_hosts = extract_route_hosts(route_val);
            let remaining_matches = extract_non_host_matchers(route_val);

            let site_header = if site_hosts.is_empty() {
                if let Some(port_listen) = custom_port_suffix {
                    port_listen.to_string()
                } else if server_http_only {
                    ":80".to_string()
                } else {
                    ":443".to_string()
                }
            } else {
                let mut formatted_hosts = Vec::with_capacity(site_hosts.len());
                for host in site_hosts.drain(..) {
                    let lower = host.to_ascii_lowercase();
                    let is_http = server_http_only || skip_hosts.contains(&lower);
                    let with_port = if let Some(p) = custom_port_suffix {
                        if !host.contains(':') {
                            format!("{host}{p}")
                        } else {
                            host.clone()
                        }
                    } else {
                        host.clone()
                    };
                    if is_http && !with_port.starts_with("http://") {
                        let tok = sanitize_caddy_token(&format!("http://{with_port}"));
                        if !tok.is_empty() {
                            formatted_hosts.push(tok);
                        }
                    } else {
                        let tok = sanitize_caddy_token(&with_port);
                        if !tok.is_empty() {
                            formatted_hosts.push(tok);
                        }
                    }
                }
                formatted_hosts.join(", ")
            };

            let mut body_lines = Vec::new();

            // Determine TLS directive if needed for host-based routes
            let raw_hosts = extract_route_hosts(route_val);
            let route_all_http = !raw_hosts.is_empty()
                && raw_hosts
                    .iter()
                    .all(|h| skip_hosts.contains(&h.to_ascii_lowercase()));
            let is_internal = raw_hosts
                .iter()
                .any(|h| internal_tls_hosts.contains(&h.to_ascii_lowercase()));
            if is_internal && !server_http_only && !route_all_http {
                body_lines.push("tls internal".to_string());
            } else if (!custom_certs_by_index.is_empty() || load_pem_count > 0)
                && !raw_hosts.is_empty()
                && !server_http_only
                && !route_all_http
            {
                if let Some((cert, key)) = raw_hosts
                    .iter()
                    .find_map(|h| hints_lower.get(&h.to_ascii_lowercase()))
                {
                    body_lines.push(format!("tls \"{cert}\" \"{key}\""));
                    if let Some(idx) = custom_certs_by_index.iter().position(|(c, _)| {
                        normalize_cert_path_slashes(c) == *cert
                            || raw_hosts
                                .iter()
                                .any(|h| c.to_ascii_lowercase().contains(&h.to_ascii_lowercase()))
                    }) {
                        used_load_files.insert(idx);
                    } else if custom_certs_by_index.len() == 1 {
                        used_load_files.insert(0);
                    }
                    if load_pem_count > 0 {
                        matched_load_pem_count += 1;
                    }
                } else if let Some((idx, (cert, key))) = custom_certs_by_index
                    .iter()
                    .enumerate()
                    .find(|(_, (cert, _))| {
                        let cert_lower = cert.to_ascii_lowercase();
                        raw_hosts
                            .iter()
                            .any(|h| cert_lower.contains(&h.to_ascii_lowercase()))
                    })
                {
                    body_lines.push(format!(
                        "tls \"{}\" \"{}\"",
                        normalize_cert_path_slashes(cert),
                        normalize_cert_path_slashes(key)
                    ));
                    used_load_files.insert(idx);
                } else if custom_certs_by_index.len() == 1 && https_non_internal_count == 1 {
                    let (cert, key) = &custom_certs_by_index[0];
                    body_lines.push(format!(
                        "tls \"{}\" \"{}\"",
                        normalize_cert_path_slashes(cert),
                        normalize_cert_path_slashes(key)
                    ));
                    used_load_files.insert(0);
                }
            }

            if let Some(handlers) = route_val.get("handle").and_then(Value::as_array) {
                render_handler_list(
                    handlers,
                    &remaining_matches,
                    0,
                    &mut body_lines,
                    &mut warnings,
                );
            }

            if body_lines.is_empty() {
                body_lines.push("respond 200".to_string());
            }

            out.push_str(&site_header);
            out.push_str(" {\n");
            for line in body_lines {
                out.push_str("    ");
                out.push_str(&line);
                out.push('\n');
            }
            out.push_str("}\n\n");
            emitted_any_site = true;
        }
    }

    for (idx, (cert, _)) in custom_certs_by_index.iter().enumerate() {
        if !used_load_files.contains(&idx) && matched_load_pem_count == 0 {
            warnings.push(format!(
                "Custom certificate '{cert}' in tls.certificates.load_files could not be mapped to a Caddyfile site block."
            ));
        }
    }
    if load_pem_count > 0 && matched_load_pem_count == 0 {
        warnings.push(
            "In-memory certificates in tls.certificates.load_pem have no inline Caddyfile syntax and were omitted."
                .to_string(),
        );
    }

    if !emitted_any_site {
        out.push_str(":80 {\n    respond \"LocOps Gateway Online (No active routes)\" 200\n}\n");
    }

    (out, warnings)
}

fn extract_tls_app_directives(
    tls_val: &Value,
    internal_hosts: &mut HashSet<String>,
    acme_emails: &mut Vec<String>,
    custom_certs: &mut Vec<(String, String)>,
    global_lines: &mut Vec<String>,
) -> usize {
    let Some(tls_obj) = tls_val.as_object() else {
        return 0;
    };

    if let Some(load_files) = tls_obj
        .get("certificates")
        .and_then(|c| c.get("load_files"))
        .and_then(Value::as_array)
    {
        for pair in load_files {
            if let (Some(cert), Some(key)) = (
                pair.get("certificate").and_then(Value::as_str),
                pair.get("key").and_then(Value::as_str),
            ) {
                custom_certs.push((cert.to_string(), key.to_string()));
            }
        }
    }

    let load_pem_count = tls_obj
        .get("certificates")
        .and_then(|c| c.get("load_pem"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    if let Some(policies) = tls_obj
        .get("automation")
        .and_then(|a| a.get("policies"))
        .and_then(Value::as_array)
    {
        for policy in policies {
            let issuers = policy.get("issuers").and_then(Value::as_array);
            let has_internal = issuers.is_some_and(|list| {
                list.iter()
                    .any(|i| i.get("module").and_then(Value::as_str) == Some("internal"))
            });
            if has_internal {
                if let Some(subjects) = policy.get("subjects").and_then(Value::as_array) {
                    for sub in subjects.iter().filter_map(Value::as_str) {
                        internal_hosts.insert(sub.to_ascii_lowercase());
                    }
                } else if !global_lines.iter().any(|l| l == "local_certs") {
                    global_lines.push("local_certs".to_string());
                }
            }
            if let Some(list) = issuers {
                for issuer in list {
                    if let Some(email) = issuer.get("email").and_then(Value::as_str) {
                        if !acme_emails.iter().any(|e| e == email) {
                            acme_emails.push(email.to_string());
                        }
                    }
                }
            }
        }
    }
    load_pem_count
}

fn extract_route_hosts(route_val: &Value) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(matches) = route_val.get("match").and_then(Value::as_array) {
        for m in matches {
            if let Some(host_arr) = m.get("host").and_then(Value::as_array) {
                for h in host_arr.iter().filter_map(Value::as_str) {
                    if !hosts.iter().any(|existing| existing == h) {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
    }
    hosts
}

fn extract_non_host_matchers(route_val: &Value) -> Vec<Map<String, Value>> {
    let mut out = Vec::new();
    if let Some(matches) = route_val.get("match").and_then(Value::as_array) {
        for m in matches {
            if let Some(obj) = m.as_object() {
                let mut filtered = obj.clone();
                filtered.remove("host");
                if !filtered.is_empty() {
                    out.push(filtered);
                }
            }
        }
    }
    out
}

fn format_inline_matcher_arg(matchers: &[Map<String, Value>]) -> Option<String> {
    if matchers.is_empty() {
        return None;
    }
    if matchers.len() == 1 && matchers[0].len() == 1 {
        if let Some(paths) = matchers[0].get("path").and_then(Value::as_array) {
            if paths.len() == 1 {
                if let Some(p) = paths[0].as_str() {
                    if p.starts_with('/') {
                        return Some(p.to_string());
                    }
                }
            }
        }
    }
    None
}

fn render_named_matcher_block(
    name: &str,
    matchers: &[Map<String, Value>],
    indent: usize,
    out: &mut Vec<String>,
) {
    let pad = "    ".repeat(indent);
    if matchers.len() == 1 {
        let m = &matchers[0];
        if m.len() == 1 {
            if let Some(paths) = m.get("path").and_then(Value::as_array) {
                let ps: Vec<String> = paths
                    .iter()
                    .filter_map(Value::as_str)
                    .map(sanitize_caddy_token)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !ps.is_empty() {
                    out.push(format!("{pad}{name} path {}", ps.join(" ")));
                    return;
                }
            }
            if let Some(methods) = m.get("method").and_then(Value::as_array) {
                let ms: Vec<String> = methods
                    .iter()
                    .filter_map(Value::as_str)
                    .map(sanitize_caddy_token)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !ms.is_empty() {
                    out.push(format!("{pad}{name} method {}", ms.join(" ")));
                    return;
                }
            }
        }
    }

    out.push(format!("{pad}{name} {{"));
    for m in matchers {
        if let Some(paths) = m.get("path").and_then(Value::as_array) {
            let ps: Vec<String> = paths
                .iter()
                .filter_map(Value::as_str)
                .map(sanitize_caddy_token)
                .filter(|s| !s.is_empty())
                .collect();
            if !ps.is_empty() {
                out.push(format!("{pad}    path {}", ps.join(" ")));
            }
        }
        if let Some(methods) = m.get("method").and_then(Value::as_array) {
            let ms: Vec<String> = methods
                .iter()
                .filter_map(Value::as_str)
                .map(sanitize_caddy_token)
                .filter(|s| !s.is_empty())
                .collect();
            if !ms.is_empty() {
                out.push(format!("{pad}    method {}", ms.join(" ")));
            }
        }
        if let Some(headers) = m.get("header").and_then(Value::as_object) {
            for (hk, hv) in headers {
                let safe_hk = sanitize_caddy_token(hk);
                if safe_hk.is_empty() {
                    continue;
                }
                let vals: Vec<String> = hv
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(sanitize_caddy_token)
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                if vals.is_empty() {
                    out.push(format!("{pad}    header {safe_hk} *"));
                } else {
                    out.push(format!("{pad}    header {safe_hk} {}", vals.join(" ")));
                }
            }
        }
    }
    out.push(format!("{pad}}}"));
}

fn render_handler_list(
    handlers: &[Value],
    route_matchers: &[Map<String, Value>],
    indent: usize,
    out: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let pad = "    ".repeat(indent);
    if indent >= MAX_JSON_SUBROUTE_DEPTH {
        warnings.push(format!(
            "Subroute nesting exceeded maximum rendering depth ({MAX_JSON_SUBROUTE_DEPTH}); nested block omitted"
        ));
        out.push(format!("{pad}# omitted deeply nested subroute"));
        return;
    }

    // If non-host matchers exist at this level and we have multiple handlers or a subroute,
    // bind them cleanly via an inline path or `@matcher` block.
    if !route_matchers.is_empty() {
        let inline_arg = format_inline_matcher_arg(route_matchers);
        if handlers.len() == 1
            && handlers[0].get("handler").and_then(Value::as_str) == Some("subroute")
        {
            if let Some(sub_routes) = handlers[0].get("routes").and_then(Value::as_array) {
                if let Some(ref p) = inline_arg {
                    // Detect `handle_path` pattern: first subroute is rewrite strip_path_prefix
                    let strip_prefix = sub_routes.first().and_then(|sr| {
                        sr.get("handle")
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.first())
                            .filter(|h| h.get("handler").and_then(Value::as_str) == Some("rewrite"))
                            .and_then(|h| h.get("strip_path_prefix").and_then(Value::as_str))
                    });
                    if let Some(prefix) = strip_prefix {
                        let rest_routes = &sub_routes[1..];
                        out.push(format!("{pad}handle_path {prefix}* {{"));
                        render_subroute_entries(rest_routes, indent + 1, out, warnings);
                        out.push(format!("{pad}}}"));
                        return;
                    }
                    out.push(format!("{pad}handle {p} {{"));
                    render_subroute_entries(sub_routes, indent + 1, out, warnings);
                    out.push(format!("{pad}}}"));
                    return;
                }
                let matcher_name = format!("@match_{}", indent + 1);
                render_named_matcher_block(&matcher_name, route_matchers, indent, out);
                out.push(format!("{pad}handle {matcher_name} {{"));
                render_subroute_entries(sub_routes, indent + 1, out, warnings);
                out.push(format!("{pad}}}"));
                return;
            }
        }
    }

    for handler in handlers {
        let htype = handler
            .get("handler")
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        match htype {
            "subroute" => {
                if let Some(sub_routes) = handler.get("routes").and_then(Value::as_array) {
                    render_subroute_entries(sub_routes, indent, out, warnings);
                }
            }
            "reverse_proxy" => render_reverse_proxy(handler, indent, out),
            "encode" => {
                let encs: Vec<String> = handler
                    .get("encodings")
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.keys()
                            .map(|k| sanitize_caddy_token(k))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["gzip".to_string()]);
                out.push(format!("{pad}encode {}", encs.join(" ")));
            }
            "headers" => render_headers_handler(handler, indent, out),
            "vars" => {
                if let Some(root_dir) = handler.get("root").and_then(Value::as_str) {
                    let safe_root = sanitize_caddy_token(root_dir);
                    if !safe_root.is_empty() {
                        out.push(format!("{pad}root * {safe_root}"));
                    }
                }
            }
            "file_server" => {
                if handler.get("browse").is_some() {
                    out.push(format!("{pad}file_server browse"));
                } else {
                    out.push(format!("{pad}file_server"));
                }
            }
            "static_response" => render_static_response(handler, indent, out),
            "rewrite" => {
                if let Some(prefix) = handler.get("strip_path_prefix").and_then(Value::as_str) {
                    let safe_prefix = sanitize_caddy_token(prefix);
                    if !safe_prefix.is_empty() {
                        out.push(format!("{pad}uri strip_prefix {safe_prefix}"));
                    }
                } else if let Some(uri) = handler.get("uri").and_then(Value::as_str) {
                    let safe_uri = sanitize_caddy_token(uri);
                    if !safe_uri.is_empty() {
                        out.push(format!("{pad}rewrite * {safe_uri}"));
                    }
                }
            }
            other => {
                let safe_other: String = other.chars().filter(|c| !c.is_control()).collect();
                warnings.push(format!(
                    "Caddy JSON handler '{safe_other}' has no full offline Caddyfile equivalent"
                ));
                out.push(format!("{pad}# unsupported handler: {safe_other}"));
            }
        }
    }
}

fn render_subroute_entries(
    sub_routes: &[Value],
    indent: usize,
    out: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let pad = "    ".repeat(indent);
    for sr in sub_routes {
        let non_host = extract_non_host_matchers(sr);
        let Some(handlers) = sr.get("handle").and_then(Value::as_array) else {
            continue;
        };

        if non_host.is_empty() {
            render_handler_list(handlers, &[], indent, out, warnings);
        } else if handlers.len() == 1
            && handlers[0].get("handler").and_then(Value::as_str) == Some("subroute")
        {
            render_handler_list(handlers, &non_host, indent, out, warnings);
        } else if let Some(inline_path) = format_inline_matcher_arg(&non_host) {
            out.push(format!("{pad}handle {inline_path} {{"));
            render_handler_list(handlers, &[], indent + 1, out, warnings);
            out.push(format!("{pad}}}"));
        } else {
            let matcher_name = format!("@sub_{}_{}", indent, out.len());
            render_named_matcher_block(&matcher_name, &non_host, indent, out);
            out.push(format!("{pad}handle {matcher_name} {{"));
            render_handler_list(handlers, &[], indent + 1, out, warnings);
            out.push(format!("{pad}}}"));
        }
    }
}

fn render_reverse_proxy(handler: &Value, indent: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(indent);
    let upstreams: Vec<String> = handler
        .get("upstreams")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|u| u.get("dial").and_then(Value::as_str))
                .map(sanitize_caddy_token)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut sublines = Vec::new();
    if let Some(headers) = handler.get("headers").and_then(Value::as_object) {
        if let Some(req_set) = headers
            .get("request")
            .and_then(|r| r.get("set"))
            .and_then(Value::as_object)
        {
            for (k, v) in req_set {
                let safe_k = sanitize_caddy_token(k);
                if safe_k.is_empty() {
                    continue;
                }
                if let Some(val) = v.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
                    sublines.push(format!(
                        "header_up {safe_k} \"{}\"",
                        escape_caddy_quoted(val)
                    ));
                }
            }
        }
        if let Some(resp_set) = headers
            .get("response")
            .and_then(|r| r.get("set"))
            .and_then(Value::as_object)
        {
            for (k, v) in resp_set {
                let safe_k = sanitize_caddy_token(k);
                if safe_k.is_empty() {
                    continue;
                }
                if let Some(val) = v.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
                    sublines.push(format!(
                        "header_down {safe_k} \"{}\"",
                        escape_caddy_quoted(val)
                    ));
                }
            }
        }
    }

    if let Some(policy) = handler
        .get("load_balancing")
        .and_then(|l| l.get("selection_policy"))
        .and_then(|s| s.get("policy"))
        .and_then(Value::as_str)
    {
        let safe_policy = sanitize_caddy_token(policy);
        if !safe_policy.is_empty() {
            sublines.push(format!("lb_policy {safe_policy}"));
        }
    }

    if let Some(health_uri) = handler
        .get("health_checks")
        .and_then(|h| h.get("active"))
        .and_then(|a| a.get("uri"))
        .and_then(Value::as_str)
    {
        let safe_uri = sanitize_caddy_token(health_uri);
        if !safe_uri.is_empty() {
            sublines.push(format!("health_uri {safe_uri}"));
        }
    }

    if let Some(transport) = handler.get("transport").and_then(Value::as_object) {
        if transport
            .get("tls")
            .and_then(|t| t.get("insecure_skip_verify"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            sublines.push("transport http {".to_string());
            sublines.push("    tls_insecure_skip_verify".to_string());
            sublines.push("}".to_string());
        }
    }

    let targets = if upstreams.is_empty() {
        "127.0.0.1:8080".to_string()
    } else {
        upstreams.join(" ")
    };

    if sublines.is_empty() {
        out.push(format!("{pad}reverse_proxy {targets}"));
    } else {
        out.push(format!("{pad}reverse_proxy {targets} {{"));
        for s in sublines {
            out.push(format!("{pad}    {s}"));
        }
        out.push(format!("{pad}}}"));
    }
}

fn render_headers_handler(handler: &Value, indent: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(indent);
    let mut ops = Vec::new();
    if let Some(resp) = handler.get("response").and_then(Value::as_object) {
        if let Some(set_map) = resp.get("set").and_then(Value::as_object) {
            for (k, v) in set_map {
                let safe_k = sanitize_caddy_token(k);
                if safe_k.is_empty() {
                    continue;
                }
                if let Some(val) = v.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
                    ops.push(format!("{safe_k} \"{}\"", escape_caddy_quoted(val)));
                }
            }
        }
        if let Some(add_map) = resp.get("add").and_then(Value::as_object) {
            for (k, v) in add_map {
                let safe_k = sanitize_caddy_token(k);
                if safe_k.is_empty() {
                    continue;
                }
                if let Some(val) = v.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
                    ops.push(format!("+{safe_k} \"{}\"", escape_caddy_quoted(val)));
                }
            }
        }
        if let Some(del_arr) = resp.get("delete").and_then(Value::as_array) {
            for k in del_arr.iter().filter_map(Value::as_str) {
                let safe_k = sanitize_caddy_token(k);
                if !safe_k.is_empty() {
                    ops.push(format!("-{safe_k}"));
                }
            }
        }
    }

    if ops.len() == 1 {
        out.push(format!("{pad}header {}", ops[0]));
    } else if !ops.is_empty() {
        out.push(format!("{pad}header {{"));
        for op in ops {
            out.push(format!("{pad}    {op}"));
        }
        out.push(format!("{pad}}}"));
    }
}

fn render_static_response(handler: &Value, indent: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(indent);
    let status = handler
        .get("status_code")
        .and_then(Value::as_u64)
        .unwrap_or(200);
    if matches!(status, 301 | 302 | 307 | 308) {
        if let Some(loc) = handler
            .get("headers")
            .and_then(|h| h.get("Location"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
        {
            let safe_loc = sanitize_caddy_token(loc);
            if !safe_loc.is_empty() {
                let suffix = match status {
                    301 => " permanent",
                    302 => "",
                    code => {
                        out.push(format!("{pad}redir {safe_loc} {code}"));
                        return;
                    }
                };
                out.push(format!("{pad}redir {safe_loc}{suffix}"));
                return;
            }
        }
    }
    let body = handler.get("body").and_then(Value::as_str).unwrap_or("");
    if body.is_empty() {
        out.push(format!("{pad}respond {status}"));
    } else {
        let escaped = escape_caddy_quoted(body);
        out.push(format!("{pad}respond \"{escaped}\" {status}"));
    }
}

// ============================================================================
// Offline Caddyfile -> Caddy v2 JSON structured converter
// ============================================================================

#[derive(Debug, Clone)]
enum CfItem {
    Line(String),
    Block {
        header: String,
        children: Vec<CfItem>,
    },
}

fn tokenize_caddy_words(line: &str) -> Vec<String> {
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

fn strip_caddy_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut prev = b' ';
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' && prev != b'\\' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == b'#' && (i == 0 || prev.is_ascii_whitespace()) {
            return &line[..i];
        }
        prev = b;
    }
    line
}

fn parse_cf_items(
    lines: &[&str],
    idx: &mut usize,
    stop_at_brace: bool,
    depth: usize,
) -> Result<Vec<CfItem>, AppError> {
    if depth > MAX_CADDYFILE_BLOCK_DEPTH {
        return Err(AppError::validation(format!(
            "Caddyfile block nesting exceeds maximum allowed depth ({MAX_CADDYFILE_BLOCK_DEPTH})"
        )));
    }
    let mut items = Vec::new();
    while *idx < lines.len() {
        let raw = strip_caddy_comment(lines[*idx]).trim();
        *idx += 1;

        if raw.is_empty() {
            continue;
        }
        if raw == "}" {
            if stop_at_brace {
                return Ok(items);
            }
            return Err(AppError::validation(
                "Unexpected closing brace '}' in Caddyfile",
            ));
        }

        if let Some(header_raw) = raw.strip_suffix('{') {
            let header = header_raw.trim().to_string();
            let children = parse_cf_items(lines, idx, true, depth + 1)?;
            items.push(CfItem::Block { header, children });
        } else {
            items.push(CfItem::Line(raw.to_string()));
        }
    }

    if stop_at_brace {
        return Err(AppError::validation("Unclosed block '{' in Caddyfile"));
    }
    Ok(items)
}

fn expand_snippet_imports(
    items: &[CfItem],
    snippets: &HashMap<String, Vec<CfItem>>,
    depth: usize,
    total_expanded: &mut usize,
) -> Result<Vec<CfItem>, AppError> {
    if depth > MAX_SNIPPET_IMPORT_DEPTH {
        return Err(AppError::validation(
            "Snippet import recursion exceeds maximum allowed depth",
        ));
    }
    let mut out = Vec::new();
    for item in items {
        match item {
            CfItem::Line(line) => {
                let words = tokenize_caddy_words(line);
                if words.len() == 2 && words[0] == "import" {
                    if let Some(body) = snippets.get(&words[1]) {
                        let expanded =
                            expand_snippet_imports(body, snippets, depth + 1, total_expanded)?;
                        out.extend(expanded);
                        continue;
                    }
                }
                *total_expanded += 1;
                if *total_expanded > MAX_SNIPPET_EXPANDED_ITEMS {
                    return Err(AppError::validation(format!(
                        "Expanded Caddyfile snippet items exceed maximum allowed count ({MAX_SNIPPET_EXPANDED_ITEMS})"
                    )));
                }
                out.push(CfItem::Line(line.clone()));
            }
            CfItem::Block { header, children } => {
                *total_expanded += 1;
                if *total_expanded > MAX_SNIPPET_EXPANDED_ITEMS {
                    return Err(AppError::validation(format!(
                        "Expanded Caddyfile snippet items exceed maximum allowed count ({MAX_SNIPPET_EXPANDED_ITEMS})"
                    )));
                }
                let expanded_children =
                    expand_snippet_imports(children, snippets, depth, total_expanded)?;
                out.push(CfItem::Block {
                    header: header.clone(),
                    children: expanded_children,
                });
            }
        }
    }
    Ok(out)
}

/// Converts Caddyfile text offline into valid Caddy v2 JSON, reporting lossy warnings only for
/// directives that cannot be translated structurally.
pub fn convert_caddyfile_to_json_offline(
    content: &str,
) -> Result<(String, Vec<String>, bool), AppError> {
    let raw_lines: Vec<&str> = content.lines().collect();
    let mut cursor = 0;
    let top_items = parse_cf_items(&raw_lines, &mut cursor, false, 0)?;

    let mut admin_obj: Option<Value> = None;
    let mut http_port: Option<u64> = None;
    let mut https_port: Option<u64> = None;
    let mut global_email: Option<String> = None;
    let mut local_certs = false;
    let mut global_disable_https = false;
    let mut snippets: HashMap<String, Vec<CfItem>> = HashMap::new();
    let mut site_blocks: Vec<(Vec<String>, Vec<CfItem>)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut has_lossy = false;

    for item in top_items {
        match item {
            CfItem::Block { header, children } if header.is_empty() => {
                // Global options block `{ ... }`
                for child in children {
                    match child {
                        CfItem::Line(line) => {
                            let words = tokenize_caddy_words(&line);
                            if words.is_empty() {
                                continue;
                            }
                            match words[0].as_str() {
                                "admin" => {
                                    if words.get(1).map(String::as_str) == Some("off") {
                                        admin_obj = Some(json!({ "disabled": true }));
                                    } else if let Some(addr) = words.get(1) {
                                        admin_obj = Some(json!({ "listen": addr }));
                                    }
                                }
                                "email" => {
                                    if let Some(em) = words.get(1) {
                                        global_email = Some(em.clone());
                                    }
                                }
                                "local_certs" => local_certs = true,
                                "auto_https" => {
                                    if words.get(1).map(String::as_str) == Some("off") {
                                        global_disable_https = true;
                                    }
                                }
                                "http_port" => {
                                    http_port = words.get(1).and_then(|s| s.parse().ok());
                                }
                                "https_port" => {
                                    https_port = words.get(1).and_then(|s| s.parse().ok());
                                }
                                "debug" => {}
                                other => {
                                    has_lossy = true;
                                    warnings.push(format!(
                                        "Global Caddyfile option '{other}' was omitted in offline JSON conversion."
                                    ));
                                }
                            }
                        }
                        CfItem::Block { header, .. } => {
                            has_lossy = true;
                            warnings.push(format!(
                                "Nested global option block '{header}' was omitted in offline JSON conversion."
                            ));
                        }
                    }
                }
            }
            CfItem::Block { header, children }
                if header.starts_with('(') && header.ends_with(')') =>
            {
                let snippet_name = header[1..header.len() - 1].trim().to_string();
                if !snippet_name.is_empty() {
                    snippets.insert(snippet_name, children);
                }
            }
            CfItem::Block { header, children } => {
                let addrs: Vec<String> = header
                    .split(',')
                    .flat_map(|part| part.split_whitespace())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                site_blocks.push((addrs, children));
            }
            CfItem::Line(line) => {
                let words = tokenize_caddy_words(&line);
                if words.len() >= 3 && words[1] == "reverse_proxy" {
                    let addr = words[0].clone();
                    let rest = words[1..].join(" ");
                    site_blocks.push((vec![addr], vec![CfItem::Line(rest)]));
                } else if !words.is_empty() {
                    has_lossy = true;
                    warnings.push(format!(
                        "Top-level directive '{}' was omitted in offline JSON conversion.",
                        words[0]
                    ));
                }
            }
        }
    }

    // Group site blocks into servers keyed by listen address tuple so `:8080` gets its own listener
    let mut server_routes: BTreeMap<Vec<String>, Vec<Value>> = BTreeMap::new();
    let mut server_skip_https: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    let mut server_disable_https: BTreeMap<Vec<String>, bool> = BTreeMap::new();
    let mut internal_tls_hosts: Vec<String> = Vec::new();
    let mut custom_cert_files: Vec<Value> = Vec::new();
    let mut seen_custom_cert_pairs: HashSet<(String, String)> = HashSet::new();

    for (raw_addrs, raw_children) in site_blocks {
        let mut total_expanded = 0usize;
        let children = expand_snippet_imports(&raw_children, &snippets, 0, &mut total_expanded)?;

        let mut listen_ports: Vec<String> = Vec::new();
        let mut hosts: Vec<String> = Vec::new();
        let mut addr_http_only = false;

        for raw in &raw_addrs {
            if let Some(port_only) = raw.strip_prefix(':') {
                let l = format!(":{port_only}");
                if !listen_ports.contains(&l) {
                    listen_ports.push(l);
                }
                if port_only == "80" {
                    addr_http_only = true;
                }
            } else {
                let is_http = raw.starts_with("http://");
                if is_http {
                    addr_http_only = true;
                }
                let stripped = raw
                    .trim_start_matches("http://")
                    .trim_start_matches("https://");
                if let Some((host_part, port_part)) = stripped.rsplit_once(':') {
                    hosts.push(host_part.to_string());
                    let l = format!(":{port_part}");
                    if !listen_ports.contains(&l) {
                        listen_ports.push(l);
                    }
                } else {
                    hosts.push(stripped.to_string());
                }
            }
        }

        if listen_ports.is_empty() {
            listen_ports = vec![":80".to_string(), ":443".to_string()];
        } else {
            listen_ports.sort();
            listen_ports.dedup();
        }

        let mut matchers_map: HashMap<String, Value> = HashMap::new();
        let mut site_tls_mode = if addr_http_only || global_disable_https {
            Some("off".to_string())
        } else {
            None
        };
        let mut custom_tls_pair: Option<(String, String)> = None;

        // First pass in site block for `@matcher` definitions and `tls` directives
        let mut directive_items = Vec::new();
        for item in children {
            match &item {
                CfItem::Line(line) => {
                    let words = tokenize_caddy_words(line);
                    if words.is_empty() {
                        continue;
                    }
                    if words[0].starts_with('@') {
                        if let Some(m_val) = parse_inline_matcher_words(&words[1..]) {
                            matchers_map.insert(words[0].clone(), m_val);
                        } else {
                            has_lossy = true;
                            warnings.push(format!(
                                "Matcher '{}' could not be converted offline.",
                                words[0]
                            ));
                        }
                        continue;
                    }
                    if words[0] == "tls" {
                        if let Some(arg1) = words.get(1) {
                            match arg1.as_str() {
                                "off" => site_tls_mode = Some("off".to_string()),
                                "internal" => site_tls_mode = Some("internal".to_string()),
                                _ if words.len() >= 3 => {
                                    site_tls_mode = Some("custom".to_string());
                                    custom_tls_pair = Some((words[1].clone(), words[2].clone()));
                                }
                                _ => {
                                    if arg1.contains('@') {
                                        global_email.get_or_insert_with(|| arg1.clone());
                                    } else {
                                        has_lossy = true;
                                        warnings.push(format!(
                                            "Unsupported tls argument '{arg1}' in offline JSON conversion."
                                        ));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    directive_items.push(item);
                }
                CfItem::Block { header, children } => {
                    let words = tokenize_caddy_words(header);
                    if let Some(first) = words.first() {
                        if first.starts_with('@') {
                            matchers_map.insert(
                                first.clone(),
                                parse_matcher_block(children, &mut has_lossy, &mut warnings),
                            );
                            continue;
                        }
                        if first == "tls" {
                            site_tls_mode = Some("internal".to_string());
                            continue;
                        }
                    }
                    directive_items.push(item);
                }
            }
        }

        if let Some((cert, key)) = custom_tls_pair {
            if seen_custom_cert_pairs.insert((cert.clone(), key.clone())) {
                custom_cert_files.push(json!({ "certificate": cert, "key": key }));
            }
        } else if site_tls_mode.as_deref() == Some("internal")
            || (local_certs && site_tls_mode.is_none())
        {
            for h in &hosts {
                if !internal_tls_hosts.contains(h) {
                    internal_tls_hosts.push(h.clone());
                }
            }
        }

        if site_tls_mode.as_deref() == Some("off") {
            if hosts.is_empty() {
                server_disable_https.insert(listen_ports.clone(), true);
            } else {
                server_skip_https
                    .entry(listen_ports.clone())
                    .or_default()
                    .extend(hosts.clone());
            }
        }

        let inner_routes = convert_directives_to_json_routes(
            &directive_items,
            &matchers_map,
            &mut has_lossy,
            &mut warnings,
            0,
        )?;

        if inner_routes.is_empty() && hosts.is_empty() {
            continue;
        }

        let route_obj = if hosts.is_empty() {
            if inner_routes.len() == 1 {
                inner_routes[0].clone()
            } else {
                json!({
                    "handle": [{
                        "handler": "subroute",
                        "routes": inner_routes
                    }],
                    "terminal": true
                })
            }
        } else {
            json!({
                "match": [{ "host": hosts }],
                "handle": [{
                    "handler": "subroute",
                    "routes": inner_routes
                }],
                "terminal": true
            })
        };

        server_routes
            .entry(listen_ports)
            .or_default()
            .push(route_obj);
    }

    let mut servers_map = Map::new();
    for (idx, (listen_ports, routes)) in server_routes.into_iter().enumerate() {
        let srv_name = if idx == 0 {
            "locops".to_string()
        } else {
            format!("srv{idx}")
        };
        let mut srv_obj = Map::new();
        srv_obj.insert("listen".to_string(), json!(listen_ports));
        srv_obj.insert("routes".to_string(), Value::Array(routes));

        if server_disable_https.get(&listen_ports) == Some(&true) {
            srv_obj.insert("automatic_https".to_string(), json!({ "disable": true }));
        } else if let Some(skip) = server_skip_https.get(&listen_ports) {
            if !skip.is_empty() {
                let mut deduped = skip.clone();
                deduped.sort();
                deduped.dedup();
                srv_obj.insert("automatic_https".to_string(), json!({ "skip": deduped }));
            }
        }

        servers_map.insert(srv_name, Value::Object(srv_obj));
    }

    let mut http_obj = Map::new();
    http_obj.insert("servers".to_string(), Value::Object(servers_map));
    if let Some(hp) = http_port {
        http_obj.insert("http_port".to_string(), json!(hp));
    }
    if let Some(sp) = https_port {
        http_obj.insert("https_port".to_string(), json!(sp));
    }

    let mut apps_obj = Map::new();
    apps_obj.insert("http".to_string(), Value::Object(http_obj));

    let mut tls_obj = Map::new();
    if !custom_cert_files.is_empty() {
        tls_obj.insert(
            "certificates".to_string(),
            json!({ "load_files": custom_cert_files }),
        );
    }
    let mut policies = Vec::new();
    if !internal_tls_hosts.is_empty() {
        policies.push(json!({
            "subjects": internal_tls_hosts,
            "issuers": [{ "module": "internal" }]
        }));
    } else if local_certs {
        policies.push(json!({
            "issuers": [{ "module": "internal" }]
        }));
    }
    if let Some(email) = global_email {
        policies.push(json!({
            "issuers": [{ "module": "acme", "email": email }]
        }));
    }
    if !policies.is_empty() {
        tls_obj.insert("automation".to_string(), json!({ "policies": policies }));
    }
    if !tls_obj.is_empty() {
        apps_obj.insert("tls".to_string(), Value::Object(tls_obj));
    }

    let mut root_map = Map::new();
    if let Some(admin) = admin_obj {
        root_map.insert("admin".to_string(), admin);
    }
    root_map.insert("apps".to_string(), Value::Object(apps_obj));

    let json_text =
        serde_json::to_string_pretty(&Value::Object(root_map)).unwrap_or_else(|_| "{}".to_string());
    Ok((json_text, warnings, has_lossy))
}

fn parse_inline_matcher_words(words: &[String]) -> Option<Value> {
    if words.is_empty() {
        return None;
    }
    let mut obj = Map::new();
    match words[0].as_str() {
        "path" => {
            obj.insert("path".to_string(), json!(&words[1..]));
        }
        "method" => {
            obj.insert("method".to_string(), json!(&words[1..]));
        }
        "header" if words.len() >= 2 => {
            let mut h = Map::new();
            let vals = if words.len() >= 3 {
                json!(&words[2..])
            } else {
                json!([])
            };
            h.insert(words[1].clone(), vals);
            obj.insert("header".to_string(), Value::Object(h));
        }
        _ => return None,
    }
    Some(Value::Object(obj))
}

fn parse_matcher_block(
    children: &[CfItem],
    has_lossy: &mut bool,
    warnings: &mut Vec<String>,
) -> Value {
    let mut obj = Map::new();
    for item in children {
        if let CfItem::Line(line) = item {
            let words = tokenize_caddy_words(line);
            if words.is_empty() {
                continue;
            }
            if let Some(Value::Object(m)) = parse_inline_matcher_words(&words) {
                for (k, v) in m {
                    obj.insert(k, v);
                }
            } else {
                *has_lossy = true;
                warnings.push(format!(
                    "Nested matcher directive '{}' was omitted in offline JSON conversion.",
                    words[0]
                ));
            }
        }
    }
    Value::Object(obj)
}

fn resolve_optional_matcher(
    arg: Option<&str>,
    matchers_map: &HashMap<String, Value>,
) -> (Option<Vec<Value>>, usize) {
    let Some(token) = arg else {
        return (None, 0);
    };
    if token.starts_with('/') {
        return (Some(vec![json!({ "path": [token] })]), 1);
    }
    if token.starts_with('@') {
        if let Some(m) = matchers_map.get(token) {
            return (Some(vec![m.clone()]), 1);
        }
        return (None, 1);
    }
    if token == "*" {
        return (None, 1);
    }
    (None, 0)
}

fn convert_directives_to_json_routes(
    items: &[CfItem],
    matchers_map: &HashMap<String, Value>,
    has_lossy: &mut bool,
    warnings: &mut Vec<String>,
    depth: usize,
) -> Result<Vec<Value>, AppError> {
    if depth > MAX_CADDYFILE_BLOCK_DEPTH {
        return Err(AppError::validation(format!(
            "Caddyfile directive nesting exceeds maximum allowed depth ({MAX_CADDYFILE_BLOCK_DEPTH})"
        )));
    }
    let mut routes = Vec::new();
    let mut plain_handlers = Vec::new();

    let flush_plain = |plain: &mut Vec<Value>, out: &mut Vec<Value>| {
        if !plain.is_empty() {
            out.push(json!({ "handle": std::mem::take(plain) }));
        }
    };

    for item in items {
        match item {
            CfItem::Line(line) => {
                let words = tokenize_caddy_words(line);
                if words.is_empty() {
                    continue;
                }
                match words[0].as_str() {
                    "reverse_proxy" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let upstreams: Vec<Value> = words[1 + consumed..]
                            .iter()
                            .map(|u| json!({ "dial": u }))
                            .collect();
                        let h = json!({
                            "handler": "reverse_proxy",
                            "upstreams": upstreams,
                        });
                        if let Some(m) = m_opt {
                            flush_plain(&mut plain_handlers, &mut routes);
                            routes.push(json!({ "match": m, "handle": [h] }));
                        } else {
                            plain_handlers.push(h);
                        }
                    }
                    "encode" => {
                        let mut enc = Map::new();
                        for fmt in words.iter().skip(1) {
                            enc.insert(fmt.clone(), json!({}));
                        }
                        if enc.is_empty() {
                            enc.insert("gzip".to_string(), json!({}));
                        }
                        plain_handlers.push(json!({ "handler": "encode", "encodings": enc }));
                    }
                    "header" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let args = &words[1 + consumed..];
                        if let Some(h) = build_header_handler_from_lines(&[args.to_vec()]) {
                            if let Some(m) = m_opt {
                                flush_plain(&mut plain_handlers, &mut routes);
                                routes.push(json!({ "match": m, "handle": [h] }));
                            } else {
                                plain_handlers.push(h);
                            }
                        }
                    }
                    "root" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        if let Some(dir) = words.get(1 + consumed) {
                            let h = json!({ "handler": "vars", "root": dir });
                            if let Some(m) = m_opt {
                                flush_plain(&mut plain_handlers, &mut routes);
                                routes.push(json!({ "match": m, "handle": [h] }));
                            } else {
                                plain_handlers.push(h);
                            }
                        }
                    }
                    "file_server" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let mut obj = Map::new();
                        obj.insert("handler".to_string(), json!("file_server"));
                        if words[1 + consumed..].iter().any(|w| w == "browse") {
                            obj.insert("browse".to_string(), json!({}));
                        }
                        let h = Value::Object(obj);
                        if let Some(m) = m_opt {
                            flush_plain(&mut plain_handlers, &mut routes);
                            routes.push(json!({ "match": m, "handle": [h] }));
                        } else {
                            plain_handlers.push(h);
                        }
                    }
                    "redir" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let args = &words[1 + consumed..];
                        if let Some(target) = args.first() {
                            let code = match args.get(1).map(String::as_str) {
                                Some("permanent") => 301u16,
                                Some("temporary") | None => 302u16,
                                Some(raw) => raw.parse::<u16>().unwrap_or(302),
                            };
                            let h = json!({
                                "handler": "static_response",
                                "status_code": code,
                                "headers": { "Location": [target] }
                            });
                            if let Some(m) = m_opt {
                                flush_plain(&mut plain_handlers, &mut routes);
                                routes.push(json!({ "match": m, "handle": [h] }));
                            } else {
                                plain_handlers.push(h);
                            }
                        }
                    }
                    "respond" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let args = &words[1 + consumed..];
                        let (body, status) = match args.len() {
                            0 => (None, 200u16),
                            1 => {
                                if let Ok(code) = args[0].parse::<u16>() {
                                    (None, code)
                                } else {
                                    (Some(args[0].clone()), 200)
                                }
                            }
                            _ => (Some(args[0].clone()), args[1].parse::<u16>().unwrap_or(200)),
                        };
                        let mut obj = Map::new();
                        obj.insert("handler".to_string(), json!("static_response"));
                        obj.insert("status_code".to_string(), json!(status));
                        if let Some(b) = body {
                            obj.insert("body".to_string(), json!(b));
                        }
                        let h = Value::Object(obj);
                        if let Some(m) = m_opt {
                            flush_plain(&mut plain_handlers, &mut routes);
                            routes.push(json!({ "match": m, "handle": [h] }));
                        } else {
                            plain_handlers.push(h);
                        }
                    }
                    other => {
                        *has_lossy = true;
                        warnings.push(format!(
                            "Unrecognized Caddyfile directive '{other}' was omitted in offline JSON conversion."
                        ));
                    }
                }
            }
            CfItem::Block { header, children } => {
                let words = tokenize_caddy_words(header);
                if words.is_empty() {
                    continue;
                }
                match words[0].as_str() {
                    "reverse_proxy" => {
                        let (m_opt, consumed) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let upstreams: Vec<Value> = words[1 + consumed..]
                            .iter()
                            .map(|u| json!({ "dial": u }))
                            .collect();
                        let mut rp = Map::new();
                        rp.insert("handler".to_string(), json!("reverse_proxy"));
                        rp.insert("upstreams".to_string(), Value::Array(upstreams));
                        populate_reverse_proxy_subdirectives(
                            &mut rp, children, has_lossy, warnings,
                        );
                        let h = Value::Object(rp);
                        if let Some(m) = m_opt {
                            flush_plain(&mut plain_handlers, &mut routes);
                            routes.push(json!({ "match": m, "handle": [h] }));
                        } else {
                            plain_handlers.push(h);
                        }
                    }
                    "handle" | "route" => {
                        flush_plain(&mut plain_handlers, &mut routes);
                        let (m_opt, _) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let sub = convert_directives_to_json_routes(
                            children,
                            matchers_map,
                            has_lossy,
                            warnings,
                            depth + 1,
                        )?;
                        let mut entry = Map::new();
                        if let Some(m) = m_opt {
                            entry.insert("match".to_string(), Value::Array(m));
                        }
                        entry.insert(
                            "handle".to_string(),
                            json!([{ "handler": "subroute", "routes": sub }]),
                        );
                        routes.push(Value::Object(entry));
                    }
                    "handle_path" => {
                        flush_plain(&mut plain_handlers, &mut routes);
                        let path_pattern = words.get(1).map(String::as_str).unwrap_or("/");
                        let prefix = path_pattern.trim_end_matches('*');
                        let mut sub = vec![json!({
                            "handle": [{
                                "handler": "rewrite",
                                "strip_path_prefix": prefix
                            }]
                        })];
                        sub.extend(convert_directives_to_json_routes(
                            children,
                            matchers_map,
                            has_lossy,
                            warnings,
                            depth + 1,
                        )?);
                        routes.push(json!({
                            "match": [{ "path": [path_pattern] }],
                            "handle": [{ "handler": "subroute", "routes": sub }]
                        }));
                    }
                    "header" => {
                        let (m_opt, _) = resolve_optional_matcher(
                            words.get(1).map(String::as_str),
                            matchers_map,
                        );
                        let mut ops = Vec::new();
                        for child in children {
                            if let CfItem::Line(l) = child {
                                let cw = tokenize_caddy_words(l);
                                if !cw.is_empty() {
                                    ops.push(cw);
                                }
                            }
                        }
                        if let Some(h) = build_header_handler_from_lines(&ops) {
                            if let Some(m) = m_opt {
                                flush_plain(&mut plain_handlers, &mut routes);
                                routes.push(json!({ "match": m, "handle": [h] }));
                            } else {
                                plain_handlers.push(h);
                            }
                        }
                    }
                    other => {
                        *has_lossy = true;
                        warnings.push(format!(
                            "Unrecognized Caddyfile block '{other}' was omitted in offline JSON conversion."
                        ));
                    }
                }
            }
        }
    }

    flush_plain(&mut plain_handlers, &mut routes);
    Ok(routes)
}

fn populate_reverse_proxy_subdirectives(
    rp: &mut Map<String, Value>,
    children: &[CfItem],
    has_lossy: &mut bool,
    warnings: &mut Vec<String>,
) {
    let mut req_set = Map::new();
    let mut resp_set = Map::new();

    for item in children {
        match item {
            CfItem::Line(line) => {
                let words = tokenize_caddy_words(line);
                if words.is_empty() {
                    continue;
                }
                match words[0].as_str() {
                    "header_up" if words.len() >= 3 => {
                        req_set.insert(words[1].clone(), json!([words[2].clone()]));
                    }
                    "header_down" if words.len() >= 3 => {
                        resp_set.insert(words[1].clone(), json!([words[2].clone()]));
                    }
                    "lb_policy" if words.len() >= 2 => {
                        rp.insert(
                            "load_balancing".to_string(),
                            json!({ "selection_policy": { "policy": words[1] } }),
                        );
                    }
                    "health_uri" if words.len() >= 2 => {
                        rp.insert(
                            "health_checks".to_string(),
                            json!({ "active": { "uri": words[1] } }),
                        );
                    }
                    other => {
                        *has_lossy = true;
                        warnings.push(format!(
                            "Unrecognized reverse_proxy directive '{other}' was omitted offline."
                        ));
                    }
                }
            }
            CfItem::Block { header, children } => {
                let words = tokenize_caddy_words(header);
                if words.first().map(String::as_str) == Some("transport")
                    && words.get(1).map(String::as_str) == Some("http")
                {
                    let mut insecure = false;
                    for child in children {
                        if let CfItem::Line(l) = child {
                            if l.trim() == "tls_insecure_skip_verify" {
                                insecure = true;
                            }
                        }
                    }
                    if insecure {
                        rp.insert(
                            "transport".to_string(),
                            json!({ "protocol": "http", "tls": { "insecure_skip_verify": true } }),
                        );
                    }
                } else if let Some(first) = words.first() {
                    *has_lossy = true;
                    warnings.push(format!(
                        "Unrecognized reverse_proxy block '{first}' was omitted offline."
                    ));
                }
            }
        }
    }

    let mut headers_obj = Map::new();
    if !req_set.is_empty() {
        headers_obj.insert("request".to_string(), json!({ "set": req_set }));
    }
    if !resp_set.is_empty() {
        headers_obj.insert("response".to_string(), json!({ "set": resp_set }));
    }
    if !headers_obj.is_empty() {
        rp.insert("headers".to_string(), Value::Object(headers_obj));
    }
}

fn build_header_handler_from_lines(lines: &[Vec<String>]) -> Option<Value> {
    let mut set_map = Map::new();
    let mut add_map = Map::new();
    let mut del_list = Vec::new();

    for words in lines {
        if words.is_empty() {
            continue;
        }
        let field = &words[0];
        if let Some(stripped) = field.strip_prefix('-') {
            del_list.push(json!(stripped));
        } else if let Some(stripped) = field.strip_prefix('+') {
            if let Some(val) = words.get(1) {
                add_map.insert(stripped.to_string(), json!([val]));
            }
        } else if let Some(val) = words.get(1) {
            set_map.insert(field.clone(), json!([val]));
        }
    }

    let mut resp_obj = Map::new();
    if !set_map.is_empty() {
        resp_obj.insert("set".to_string(), Value::Object(set_map));
    }
    if !add_map.is_empty() {
        resp_obj.insert("add".to_string(), Value::Object(add_map));
    }
    if !del_list.is_empty() {
        resp_obj.insert("delete".to_string(), Value::Array(del_list));
    }
    if resp_obj.is_empty() {
        None
    } else {
        Some(json!({ "handler": "headers", "response": Value::Object(resp_obj) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_convert_bootstrap_only_and_empty_json_emit_valid_site_block() {
        let empty = serde_json::json!({});
        let (rendered_empty, warnings_empty) = convert_json_to_caddyfile(&empty);
        assert!(warnings_empty.is_empty());
        assert!(rendered_empty.contains(":80 {"));
        assert!(rendered_empty.contains("respond \"LocOps Gateway Online (No active routes)\" 200"));

        let bootstrap = serde_json::json!({ "admin": { "listen": "127.0.0.1:2019" } });
        let (rendered_boot, warnings_boot) = convert_json_to_caddyfile(&bootstrap);
        assert!(warnings_boot.is_empty());
        assert!(rendered_boot.contains("admin 127.0.0.1:2019"));
        assert!(rendered_boot.contains(":80 {"));
    }

    #[test]
    fn test_convert_json_with_subroute_and_headers_roundtrip() {
        let sample = serde_json::json!({
            "apps": {
                "http": {
                    "servers": {
                        "srv0": {
                            "listen": [":443"],
                            "routes": [
                                {
                                    "match": [{ "host": ["api.localhost"] }],
                                    "handle": [
                                        {
                                            "handler": "subroute",
                                            "routes": [
                                                {
                                                    "handle": [
                                                        {
                                                            "handler": "reverse_proxy",
                                                            "upstreams": [{ "dial": "127.0.0.1:8080" }],
                                                            "headers": {
                                                                "request": {
                                                                    "set": { "X-Forwarded-Proto": ["{http.request.scheme}"] }
                                                                }
                                                            }
                                                        }
                                                    ]
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ]
                        }
                    }
                },
                "tls": {
                    "automation": {
                        "policies": [
                            {
                                "subjects": ["api.localhost"],
                                "issuers": [{ "module": "internal" }]
                            }
                        ]
                    }
                }
            }
        });
        let (caddyfile, warnings) = convert_json_to_caddyfile(&sample);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(caddyfile.contains("api.localhost {"));
        assert!(caddyfile.contains("tls internal"));
        assert!(caddyfile.contains("reverse_proxy 127.0.0.1:8080"));
        assert!(caddyfile.contains("header_up X-Forwarded-Proto"));
    }

    #[test]
    fn test_convert_json_to_caddyfile_escapes_malicious_tokens_and_quoted_bodies() {
        let malicious = json!({
            "admin": { "listen": "127.0.0.1:2019\nadmin 0.0.0.0:2019" },
            "apps": {
                "tls": {
                    "automation": {
                        "policies": [
                            { "issuers": [{ "module": "acme", "email": "a@b.c\n}" }] }
                        ]
                    }
                },
                "http": {
                    "servers": {
                        "srv0": {
                            "listen": [":80"],
                            "routes": [
                                {
                                    "match": [{ "host": ["app.localhost\nrespond 500"] }],
                                    "handle": [
                                        {
                                            "handler": "reverse_proxy",
                                            "upstreams": [{ "dial": "127.0.0.1:8080\nheader_up X-Evil 1" }],
                                            "headers": {
                                                "request": {
                                                    "set": {
                                                        "X-Safe": ["val\"\n    respond \"injected\" 200"]
                                                    }
                                                }
                                            }
                                        },
                                        {
                                            "handler": "static_response",
                                            "status_code": 200,
                                            "body": "ok\"\nrespond \"pwn\" 500"
                                        }
                                    ]
                                }
                            ]
                        }
                    }
                }
            }
        });

        let (caddyfile, _) = convert_json_to_caddyfile(&malicious);
        assert!(
            !caddyfile.lines().any(|l| {
                let t = l.trim();
                t.starts_with("admin 0.0.0.0")
                    || t.starts_with("respond \"injected\"")
                    || t.starts_with("respond \"pwn\"")
                    || t.starts_with("header_up X-Evil")
            }),
            "malicious JSON fields must never inject standalone Caddyfile directives:\n{caddyfile}"
        );
    }

    #[test]
    fn test_offline_caddyfile_rejects_snippet_expansion_bomb_and_excessive_nesting() {
        let mut bomb = String::from("(s0) {\n    respond \"x\" 200\n}\n");
        for i in 1..=8 {
            let prev = i - 1;
            bomb.push_str(&format!(
                "(s{i}) {{\n    import s{prev}\n    import s{prev}\n    import s{prev}\n    import s{prev}\n}}\n"
            ));
        }
        bomb.push_str("app.localhost {\n    import s8\n}\n");
        let bomb_err = convert_caddyfile_to_json_offline(&bomb).unwrap_err();
        assert!(
            bomb_err.to_string().contains("exceed") || bomb_err.to_string().contains("depth"),
            "unexpected bomb error: {bomb_err}"
        );

        let mut deep = String::from("app.localhost {\n");
        for _ in 0..40 {
            deep.push_str("    handle {\n");
        }
        deep.push_str("        respond 200\n");
        for _ in 0..40 {
            deep.push_str("    }\n");
        }
        deep.push_str("}\n");
        let deep_err = convert_caddyfile_to_json_offline(&deep).unwrap_err();
        assert!(
            deep_err.to_string().contains("nesting") || deep_err.to_string().contains("depth"),
            "unexpected depth error: {deep_err}"
        );
    }

    #[test]
    fn caddyfile_to_json_converts_websocket_block_matcher_and_403_response() {
        let cf = r#"
nows.localhost {
    @locops_block_ws {
        header Connection *Upgrade*
        header Upgrade websocket
    }
    respond @locops_block_ws 403
    reverse_proxy 127.0.0.1:4100
    tls internal
}
"#;
        let (converted, warnings, has_lossy) =
            convert_caddyfile_to_json_offline(cf).expect("conversion should succeed");
        assert!(!has_lossy, "warnings: {warnings:?}");
        let parsed: Value = serde_json::from_str(&converted).unwrap();
        let servers = parsed["apps"]["http"]["servers"].as_object().unwrap();
        let routes = servers.values().next().unwrap()["routes"]
            .as_array()
            .unwrap();
        let subroutes = routes[0]["handle"][0]["routes"].as_array().unwrap();
        assert_eq!(
            subroutes[0]["match"][0]["header"]["Upgrade"][0],
            serde_json::json!("websocket")
        );
        assert_eq!(subroutes[0]["handle"][0]["handler"], "static_response");
        assert_eq!(subroutes[0]["handle"][0]["status_code"], 403);
        assert_eq!(subroutes[1]["handle"][0]["handler"], "reverse_proxy");
    }
}
