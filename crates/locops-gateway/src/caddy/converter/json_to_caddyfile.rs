use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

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
