pub use crate::application::diagnostics_service::is_sensitive_header_name;
use crate::domain::models::Route;
use crate::domain::secrets::SECRET_URI_SCHEME;

/// Returns a cloned `Route` whose sensitive `custom_headers` values (unless already a
/// `locops-secret://` reference) are replaced with `"[REDACTED]"`.
#[must_use]
pub fn redact_route_sensitive_headers(route: &Route) -> Route {
    let mut cloned = route.clone();
    for h in &mut cloned.custom_headers {
        if is_sensitive_header_name(&h.name) && !h.value.starts_with(SECRET_URI_SCHEME) {
            h.value = "[REDACTED]".to_string();
        }
    }
    cloned
}

/// Redacts sensitive HTTP header directives inside a preserved unmanaged directive string
/// (handling `@global: ...` and `@site(domain): ...` prefixes cleanly).
#[must_use]
pub fn redact_preserved_directive(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("@global:") {
        let body = rest.trim_start();
        return format!("@global: {}", redact_caddyfile_sensitive_headers(body));
    }
    if let Some(rest) = trimmed.strip_prefix("@site(") {
        if let Some((site_domain, body)) = rest.split_once("):") {
            let clean_body = body.trim_start();
            return format!(
                "@site({site_domain}): {}",
                redact_caddyfile_sensitive_headers(clean_body)
            );
        }
    }
    redact_caddyfile_sensitive_headers(trimmed)
}

/// Redacts sensitive HTTP header directive values inside a rendered Caddyfile snippet.
#[must_use]
pub fn redact_caddyfile_sensitive_headers(caddyfile: &str) -> String {
    let mut out = String::with_capacity(caddyfile.len());
    let mut header_block_depth: usize = 0;

    for segment in caddyfile.split_inclusive('\n') {
        let (line_no_nl, has_nl) = match segment.strip_suffix('\n') {
            Some(s) => (s, true),
            None => (segment, false),
        };
        let (line_body, has_cr) = match line_no_nl.strip_suffix('\r') {
            Some(s) => (s, true),
            None => (line_no_nl, false),
        };

        let trimmed_start = line_body.trim_start();
        let trimmed = trimmed_start.trim_end();
        let indent_len = line_body.len() - trimmed_start.len();
        let indent = &line_body[..indent_len];

        let mut tokens = trimmed.split_whitespace();
        let first = tokens.next();
        let second = tokens.next();

        if header_block_depth > 0 {
            if trimmed == "}" {
                header_block_depth -= 1;
                out.push_str(segment);
                continue;
            }
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let (Some(name), Some(_val)) = (first, second) {
                    if is_sensitive_header_name(name) {
                        out.push_str(indent);
                        out.push_str(name);
                        out.push_str(" \"[REDACTED]\"");
                        if has_cr {
                            out.push('\r');
                        }
                        if has_nl {
                            out.push('\n');
                        }
                        continue;
                    }
                }
            }
            if trimmed.ends_with('{') {
                header_block_depth += 1;
            }
            out.push_str(segment);
            continue;
        }

        if let Some(dir @ ("header_up" | "header_down" | "header")) = first {
            if trimmed.ends_with('{') {
                header_block_depth = 1;
                out.push_str(segment);
                continue;
            }
            // Handle optional `@matcher`, `*` wildcard, or `/path/*` matcher token before header name.
            let (prefix, header_name, has_val) = match second {
                Some(tok) if tok == "*" || tok.starts_with('@') || tok.starts_with('/') => {
                    let hname = tokens.next();
                    (format!("{dir} {tok}"), hname, tokens.next().is_some())
                }
                Some(tok) => (dir.to_string(), Some(tok), tokens.next().is_some()),
                None => (dir.to_string(), None, false),
            };
            if let Some(name) = header_name {
                if is_sensitive_header_name(name) && has_val {
                    out.push_str(indent);
                    out.push_str(&prefix);
                    out.push(' ');
                    out.push_str(name);
                    out.push_str(" \"[REDACTED]\"");
                    if has_cr {
                        out.push('\r');
                    }
                    if has_nl {
                        out.push('\n');
                    }
                    continue;
                }
            }
        }

        out.push_str(segment);
    }
    out
}

fn redact_header_value_entry(header_val: &mut serde_json::Value) -> bool {
    match header_val {
        serde_json::Value::String(s) => {
            if s != "[REDACTED]" {
                *s = "[REDACTED]".to_string();
                true
            } else {
                false
            }
        }
        serde_json::Value::Array(arr) => {
            let mut modified = false;
            for item in arr.iter_mut() {
                if let Some(s) = item.as_str() {
                    if s != "[REDACTED]" {
                        *item = serde_json::Value::String("[REDACTED]".to_string());
                        modified = true;
                    }
                } else {
                    *item = serde_json::Value::String("[REDACTED]".to_string());
                    modified = true;
                }
            }
            modified
        }
        other => {
            *other = serde_json::Value::String("[REDACTED]".to_string());
            true
        }
    }
}

fn redact_caddy_header_map(headers_obj: &mut serde_json::Map<String, serde_json::Value>) -> bool {
    let mut modified = false;
    for dir_key in ["request", "response"] {
        let Some(dir_obj) = headers_obj.get_mut(dir_key).and_then(|v| v.as_object_mut()) else {
            continue;
        };
        for op_key in ["set", "add"] {
            let Some(op_obj) = dir_obj.get_mut(op_key).and_then(|v| v.as_object_mut()) else {
                continue;
            };
            for (header_name, header_val) in op_obj.iter_mut() {
                if !is_sensitive_header_name(header_name) {
                    continue;
                }
                if redact_header_value_entry(header_val) {
                    modified = true;
                }
            }
        }
    }

    // Also redact flat header maps (e.g. `static_response.headers`: `{"Set-Cookie": ["..."]}`).
    for (key, val) in headers_obj.iter_mut() {
        if key == "request" || key == "response" {
            continue;
        }
        if is_sensitive_header_name(key) && redact_header_value_entry(val) {
            modified = true;
        }
    }
    modified
}

fn redact_caddy_json_value_headers(value: &mut serde_json::Value) -> bool {
    let mut modified = false;
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                if redact_caddy_json_value_headers(item) {
                    modified = true;
                }
            }
        }
        serde_json::Value::Object(map) => {
            let is_headers_handler = map.get("handler").and_then(|v| v.as_str()) == Some("headers");
            if is_headers_handler && redact_caddy_header_map(map) {
                modified = true;
            }
            if let Some(headers_obj) = map.get_mut("headers").and_then(|v| v.as_object_mut()) {
                if redact_caddy_header_map(headers_obj) {
                    modified = true;
                }
            }
            for (k, v) in map.iter_mut() {
                if k == "headers" {
                    continue;
                }
                if redact_caddy_json_value_headers(v) {
                    modified = true;
                }
            }
        }
        _ => {}
    }
    modified
}

/// Redacts sensitive HTTP header values inside Caddy v2 JSON (`reverse_proxy.headers` and `headers` handlers)
/// without disturbing certificate file paths (`tls.certificates.load_files`).
#[must_use]
pub fn redact_caddy_json_http_headers(root: &mut serde_json::Value) -> bool {
    redact_caddy_json_value_headers(root)
}
