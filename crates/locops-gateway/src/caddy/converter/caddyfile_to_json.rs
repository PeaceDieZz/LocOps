use std::collections::{BTreeMap, HashMap, HashSet};

use locops_core::domain::app_error::AppError;
use serde_json::{json, Map, Value};

const MAX_SNIPPET_IMPORT_DEPTH: usize = 8;
const MAX_CADDYFILE_BLOCK_DEPTH: usize = 32;
const MAX_SNIPPET_EXPANDED_ITEMS: usize = 4_096;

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
