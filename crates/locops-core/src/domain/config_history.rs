//! Pure domain models and deterministic diff engine for Configuration History & Diff (LOC-0070).
//!
//! Security & privacy invariants:
//! - Private TLS keys and SecretStore values are never included in `ManagedStateSnapshot`.
//! - Custom route header values are redacted via `redact_route_headers_for_bundle` before
//!   persisting snapshots or computing diffs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::application::diagnostics_service::is_sensitive_header_name;
use crate::application::diagnostics_service::redact_route_headers_for_bundle;
use crate::domain::dns::{DomainKind, DomainRegistryEntry};
use crate::domain::firewall::FirewallAction;
use crate::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
use crate::domain::models::{Project, Route, RouteStatus, TlsMode};
use crate::domain::secrets::SECRET_URI_SCHEME;

/// Current schema version for serialized `ManagedStateSnapshot` payloads.
pub const MANAGED_STATE_SCHEMA_VERSION: u32 = 1;

/// Upper bound on total lines for full LCS line diff before falling back to a single replace hunk.
const MAX_DIFF_LINES: usize = 2000;

/// Redacted, secret-free snapshot of a LocOps Project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSnapshotItem {
    pub id: String,
    pub name: String,
    pub root_path: Option<String>,
    pub icon: String,
    pub icon_color: String,
    pub sort_order: i64,
}

/// Redacted, secret-free snapshot of a LocOps reverse-proxy Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSnapshotItem {
    pub id: String,
    pub project_id: String,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: TlsMode,
    pub status: RouteStatus,
    pub websocket_support: bool,
    pub custom_headers: Vec<(String, String)>,
}

/// Snapshot of a managed Domain Registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSnapshotItem {
    pub domain: String,
    pub kind: DomainKind,
    pub expected_ip: Option<String>,
    pub assigned_route_id: Option<String>,
    pub assigned_project_id: Option<String>,
}

/// Snapshot of a custom firewall rule strictly bound to a managed LocOps route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFirewallRuleSnapshot {
    pub rule_id: String,
    pub route_id: String,
    pub display_name: String,
    pub direction: RuleDirection,
    pub action: FirewallAction,
    pub protocol: TransportProtocol,
    pub port: u16,
    pub profile: FirewallProfile,
    #[serde(default)]
    pub remote_ips: Vec<String>,
}

/// Full deterministic, secret-free snapshot of LocOps-managed configuration state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedStateSnapshot {
    pub schema_version: u32,
    pub projects: Vec<ProjectSnapshotItem>,
    pub routes: Vec<RouteSnapshotItem>,
    pub domains: Vec<DomainSnapshotItem>,
    pub caddyfile: String,
    pub includes_projects_and_domains: bool,
    #[serde(default)]
    pub route_firewall_rules: Vec<RouteFirewallRuleSnapshot>,
}

fn build_redacted_route_items(routes: &[Route]) -> (Vec<RouteSnapshotItem>, usize) {
    let mut redacted_count = 0usize;
    let mut items: Vec<RouteSnapshotItem> = routes
        .iter()
        .map(|route| {
            let redacted = redact_route_headers_for_bundle(&route.custom_headers);
            for (orig, (_, masked)) in route.custom_headers.iter().zip(redacted.iter()) {
                if orig.value != "[REDACTED]" && masked == "[REDACTED]" {
                    redacted_count += 1;
                }
            }
            RouteSnapshotItem {
                id: route.id.to_string(),
                project_id: route.project_id.to_string(),
                domain: route.domain.as_str().to_string(),
                target_host: route.target.host().to_string(),
                target_port: route.target.port(),
                tls_mode: route.tls_mode,
                status: route.status,
                websocket_support: route.websocket_support,
                custom_headers: redacted,
            }
        })
        .collect();
    items.sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.id.cmp(&b.id)));
    (items, redacted_count)
}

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

impl ManagedStateSnapshot {
    /// Captures a complete, deterministically ordered, redacted snapshot from live managed entities.
    #[must_use]
    pub fn from_live_state(
        projects: &[Project],
        routes: &[Route],
        domains: &[DomainRegistryEntry],
        caddyfile: &str,
    ) -> (Self, usize) {
        let mut project_items: Vec<ProjectSnapshotItem> = projects
            .iter()
            .map(|p| ProjectSnapshotItem {
                id: p.id.to_string(),
                name: p.name.clone(),
                root_path: p.root_path.clone(),
                icon: p.icon.clone(),
                icon_color: p.icon_color.clone(),
                sort_order: p.sort_order,
            })
            .collect();
        project_items.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });

        let (route_items, redacted_count) = build_redacted_route_items(routes);

        let mut domain_items: Vec<DomainSnapshotItem> = domains
            .iter()
            .map(|d| DomainSnapshotItem {
                domain: d.domain.as_str().to_string(),
                kind: d.kind,
                expected_ip: d.expected_ip.map(|ip| ip.to_string()),
                assigned_route_id: d.assigned_route_id.map(|id| id.to_string()),
                assigned_project_id: d.assigned_project_id.map(|id| id.to_string()),
            })
            .collect();
        domain_items.sort_by(|a, b| a.domain.cmp(&b.domain));

        (
            Self {
                schema_version: MANAGED_STATE_SCHEMA_VERSION,
                projects: project_items,
                routes: route_items,
                domains: domain_items,
                caddyfile: redact_caddyfile_sensitive_headers(caddyfile),
                includes_projects_and_domains: true,
                route_firewall_rules: Vec::new(),
            },
            redacted_count,
        )
    }

    /// Attaches deterministically sorted route-bound firewall rules to this snapshot.
    #[must_use]
    pub fn with_firewall_rules(mut self, mut rules: Vec<RouteFirewallRuleSnapshot>) -> Self {
        rules.sort_by(|a, b| {
            a.route_id
                .cmp(&b.route_id)
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        self.route_firewall_rules = rules;
        self
    }

    /// Fallback snapshot constructor for legacy `v006` entries containing only routes and Caddyfile.
    #[must_use]
    pub fn from_routes_only(routes: &[Route], caddyfile: &str) -> (Self, usize) {
        let (route_items, redacted_count) = build_redacted_route_items(routes);
        (
            Self {
                schema_version: MANAGED_STATE_SCHEMA_VERSION,
                projects: Vec::new(),
                routes: route_items,
                domains: Vec::new(),
                caddyfile: redact_caddyfile_sensitive_headers(caddyfile),
                includes_projects_and_domains: false,
                route_firewall_rules: Vec::new(),
            },
            redacted_count,
        )
    }
}

/// Classification of a structural diff item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffChangeKind {
    Added,
    Removed,
    Modified,
}

/// Single field change inside an entity diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Structural diff entry for a reverse-proxy route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDiffEntry {
    pub domain: String,
    pub change_kind: DiffChangeKind,
    pub before_target: Option<String>,
    pub after_target: Option<String>,
    pub before_status: Option<RouteStatus>,
    pub after_status: Option<RouteStatus>,
    pub field_changes: Vec<FieldDiff>,
}

/// Structural diff entry for a LocOps project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDiffEntry {
    pub id: String,
    pub name: String,
    pub change_kind: DiffChangeKind,
    pub field_changes: Vec<FieldDiff>,
}

/// Structural diff entry for a Domain Registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainDiffEntry {
    pub domain: String,
    pub change_kind: DiffChangeKind,
    pub field_changes: Vec<FieldDiff>,
}

/// Line classification in a unified Caddyfile diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineDiffKind {
    Context,
    Added,
    Removed,
}

/// Single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: LineDiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub content: String,
}

/// Contextual unified diff hunk with 1-based line ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub lines: Vec<DiffLine>,
}

/// Endpoint metadata supplied to [`compute_config_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiffMeta {
    pub base_label: String,
    pub target_label: String,
    pub base_hash: String,
    pub target_hash: String,
    pub base_timestamp_epoch_s: Option<u64>,
    pub target_timestamp_epoch_s: Option<u64>,
}

/// Complete structural + unified Caddyfile diff report between two configuration states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffReport {
    pub base_label: String,
    pub target_label: String,
    pub base_hash: String,
    pub target_hash: String,
    pub base_timestamp_epoch_s: Option<u64>,
    pub target_timestamp_epoch_s: Option<u64>,
    pub has_changes: bool,
    pub routes_added: usize,
    pub routes_removed: usize,
    pub routes_modified: usize,
    pub projects_changed: usize,
    pub domains_changed: usize,
    pub caddyfile_lines_added: usize,
    pub caddyfile_lines_removed: usize,
    pub route_diffs: Vec<RouteDiffEntry>,
    pub project_diffs: Vec<ProjectDiffEntry>,
    pub domain_diffs: Vec<DomainDiffEntry>,
    pub caddyfile_hunks: Vec<DiffHunk>,
    pub unified_caddyfile_diff: String,
    pub includes_projects_and_domains: bool,
    pub redacted_headers_count: usize,
}

fn split_normalized_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let normalized_end = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    normalized_end
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// Computes deterministic LCS unified diff hunks with `context_lines` around edits.
///
/// Falls back cleanly to a single replace hunk when `before_lines + after_lines > MAX_DIFF_LINES`.
#[must_use]
pub fn compute_unified_line_diff(
    before: &str,
    after: &str,
    context_lines: usize,
) -> (Vec<DiffHunk>, usize, usize) {
    let old_lines = split_normalized_lines(before);
    let new_lines = split_normalized_lines(after);

    if old_lines == new_lines {
        return (Vec::new(), 0, 0);
    }

    if old_lines.len().saturating_add(new_lines.len()) > MAX_DIFF_LINES {
        let mut lines = Vec::with_capacity(old_lines.len() + new_lines.len());
        for (idx, line) in old_lines.iter().enumerate() {
            lines.push(DiffLine {
                kind: LineDiffKind::Removed,
                old_line: Some(idx + 1),
                new_line: None,
                content: (*line).to_string(),
            });
        }
        for (idx, line) in new_lines.iter().enumerate() {
            lines.push(DiffLine {
                kind: LineDiffKind::Added,
                old_line: None,
                new_line: Some(idx + 1),
                content: (*line).to_string(),
            });
        }
        let added = new_lines.len();
        let removed = old_lines.len();
        let hunk = DiffHunk {
            old_start: if removed > 0 { 1 } else { 0 },
            old_count: removed,
            new_start: if added > 0 { 1 } else { 0 },
            new_count: added,
            lines,
        };
        return (vec![hunk], added, removed);
    }

    let n = old_lines.len();
    let m = new_lines.len();
    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let val = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
            dp[i * stride + j] = val;
        }
    }

    let mut ops: Vec<DiffLine> = Vec::with_capacity(n + m);
    let mut i = 0usize;
    let mut j = 0usize;
    let mut added_total = 0usize;
    let mut removed_total = 0usize;

    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push(DiffLine {
                kind: LineDiffKind::Context,
                old_line: Some(i + 1),
                new_line: Some(j + 1),
                content: old_lines[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            ops.push(DiffLine {
                kind: LineDiffKind::Removed,
                old_line: Some(i + 1),
                new_line: None,
                content: old_lines[i].to_string(),
            });
            removed_total += 1;
            i += 1;
        } else {
            ops.push(DiffLine {
                kind: LineDiffKind::Added,
                old_line: None,
                new_line: Some(j + 1),
                content: new_lines[j].to_string(),
            });
            added_total += 1;
            j += 1;
        }
    }

    while i < n {
        ops.push(DiffLine {
            kind: LineDiffKind::Removed,
            old_line: Some(i + 1),
            new_line: None,
            content: old_lines[i].to_string(),
        });
        removed_total += 1;
        i += 1;
    }

    while j < m {
        ops.push(DiffLine {
            kind: LineDiffKind::Added,
            old_line: None,
            new_line: Some(j + 1),
            content: new_lines[j].to_string(),
        });
        added_total += 1;
        j += 1;
    }

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (op.kind != LineDiffKind::Context).then_some(idx))
        .collect();

    if change_indices.is_empty() {
        return (Vec::new(), 0, 0);
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = idx
            .saturating_add(context_lines)
            .saturating_add(1)
            .min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let hunks = ranges
        .into_iter()
        .map(|(start, end)| {
            let slice = ops[start..end].to_vec();
            let old_count = slice.iter().filter(|l| l.old_line.is_some()).count();
            let new_count = slice.iter().filter(|l| l.new_line.is_some()).count();
            let old_start = slice.iter().find_map(|l| l.old_line).unwrap_or(0);
            let new_start = slice.iter().find_map(|l| l.new_line).unwrap_or(0);
            DiffHunk {
                old_start,
                old_count,
                new_start,
                new_count,
                lines: slice,
            }
        })
        .collect();

    (hunks, added_total, removed_total)
}

/// Renders unified diff hunks into standard unified diff text.
#[must_use]
pub fn format_unified_diff(base_label: &str, target_label: &str, hunks: &[DiffHunk]) -> String {
    if hunks.is_empty() {
        return String::new();
    }

    let mut out = format!("--- {base_label}\n+++ {target_label}\n");
    for hunk in hunks {
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
        ));
        for line in &hunk.lines {
            let prefix = match line.kind {
                LineDiffKind::Context => ' ',
                LineDiffKind::Added => '+',
                LineDiffKind::Removed => '-',
            };
            out.push(prefix);
            out.push_str(&line.content);
            out.push('\n');
        }
    }
    out
}

fn format_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') && !host.ends_with(']') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_tls_mode(mode: TlsMode) -> String {
    match mode {
        TlsMode::Auto => "auto",
        TlsMode::InternalCa => "internal_ca",
        TlsMode::CustomCert => "custom_cert",
        TlsMode::Disabled => "disabled",
    }
    .to_string()
}

fn format_route_status(status: RouteStatus) -> String {
    match status {
        RouteStatus::Active => "active",
        RouteStatus::Inactive => "inactive",
        RouteStatus::Degraded => "degraded",
        RouteStatus::Error => "error",
    }
    .to_string()
}

fn format_headers(headers: &[(String, String)]) -> String {
    if headers.is_empty() {
        return "none".to_string();
    }
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Computes a deterministic structural and unified Caddyfile diff between two managed state snapshots.
#[must_use]
pub fn compute_config_diff(
    base: &ManagedStateSnapshot,
    target: &ManagedStateSnapshot,
    meta: ConfigDiffMeta,
    redacted_headers_count: usize,
) -> ConfigDiffReport {
    let base_routes: BTreeMap<String, &RouteSnapshotItem> = base
        .routes
        .iter()
        .map(|r| (r.domain.to_ascii_lowercase(), r))
        .collect();
    let target_routes: BTreeMap<String, &RouteSnapshotItem> = target
        .routes
        .iter()
        .map(|r| (r.domain.to_ascii_lowercase(), r))
        .collect();

    let mut route_diffs = Vec::new();
    let mut routes_added = 0usize;
    let mut routes_removed = 0usize;
    let mut routes_modified = 0usize;

    for (domain, t_route) in &target_routes {
        if let Some(b_route) = base_routes.get(domain) {
            let mut field_changes = Vec::new();
            let b_target = format_target(&b_route.target_host, b_route.target_port);
            let t_target = format_target(&t_route.target_host, t_route.target_port);
            if b_target != t_target {
                field_changes.push(FieldDiff {
                    field: "target".to_string(),
                    before: b_target.clone(),
                    after: t_target.clone(),
                });
            }
            if b_route.tls_mode != t_route.tls_mode {
                field_changes.push(FieldDiff {
                    field: "tls_mode".to_string(),
                    before: format_tls_mode(b_route.tls_mode),
                    after: format_tls_mode(t_route.tls_mode),
                });
            }
            if b_route.status != t_route.status {
                field_changes.push(FieldDiff {
                    field: "status".to_string(),
                    before: format_route_status(b_route.status),
                    after: format_route_status(t_route.status),
                });
            }
            if b_route.websocket_support != t_route.websocket_support {
                field_changes.push(FieldDiff {
                    field: "websocket_support".to_string(),
                    before: b_route.websocket_support.to_string(),
                    after: t_route.websocket_support.to_string(),
                });
            }
            if b_route.project_id != t_route.project_id {
                field_changes.push(FieldDiff {
                    field: "project_id".to_string(),
                    before: b_route.project_id.clone(),
                    after: t_route.project_id.clone(),
                });
            }
            let b_headers = format_headers(&b_route.custom_headers);
            let t_headers = format_headers(&t_route.custom_headers);
            if b_headers != t_headers {
                field_changes.push(FieldDiff {
                    field: "custom_headers".to_string(),
                    before: b_headers,
                    after: t_headers,
                });
            }

            if !field_changes.is_empty() {
                routes_modified += 1;
                route_diffs.push(RouteDiffEntry {
                    domain: t_route.domain.clone(),
                    change_kind: DiffChangeKind::Modified,
                    before_target: Some(b_target),
                    after_target: Some(t_target),
                    before_status: Some(b_route.status),
                    after_status: Some(t_route.status),
                    field_changes,
                });
            }
        } else {
            routes_added += 1;
            let t_target = format_target(&t_route.target_host, t_route.target_port);
            route_diffs.push(RouteDiffEntry {
                domain: t_route.domain.clone(),
                change_kind: DiffChangeKind::Added,
                before_target: None,
                after_target: Some(t_target),
                before_status: None,
                after_status: Some(t_route.status),
                field_changes: Vec::new(),
            });
        }
    }

    for (domain, b_route) in &base_routes {
        if !target_routes.contains_key(domain) {
            routes_removed += 1;
            let b_target = format_target(&b_route.target_host, b_route.target_port);
            route_diffs.push(RouteDiffEntry {
                domain: b_route.domain.clone(),
                change_kind: DiffChangeKind::Removed,
                before_target: Some(b_target),
                after_target: None,
                before_status: Some(b_route.status),
                after_status: None,
                field_changes: Vec::new(),
            });
        }
    }

    route_diffs.sort_by(|a, b| a.domain.cmp(&b.domain));

    let includes_projects_and_domains =
        base.includes_projects_and_domains && target.includes_projects_and_domains;

    let mut project_diffs = Vec::new();
    let mut domain_diffs = Vec::new();

    if includes_projects_and_domains {
        let base_projects: BTreeMap<&str, &ProjectSnapshotItem> =
            base.projects.iter().map(|p| (p.id.as_str(), p)).collect();
        let target_projects: BTreeMap<&str, &ProjectSnapshotItem> =
            target.projects.iter().map(|p| (p.id.as_str(), p)).collect();

        for (id, t_proj) in &target_projects {
            if let Some(b_proj) = base_projects.get(id) {
                let mut field_changes = Vec::new();
                if b_proj.name != t_proj.name {
                    field_changes.push(FieldDiff {
                        field: "name".to_string(),
                        before: b_proj.name.clone(),
                        after: t_proj.name.clone(),
                    });
                }
                if b_proj.root_path != t_proj.root_path {
                    field_changes.push(FieldDiff {
                        field: "root_path".to_string(),
                        before: b_proj.root_path.clone().unwrap_or_default(),
                        after: t_proj.root_path.clone().unwrap_or_default(),
                    });
                }
                if b_proj.icon != t_proj.icon {
                    field_changes.push(FieldDiff {
                        field: "icon".to_string(),
                        before: b_proj.icon.clone(),
                        after: t_proj.icon.clone(),
                    });
                }
                if b_proj.icon_color != t_proj.icon_color {
                    field_changes.push(FieldDiff {
                        field: "icon_color".to_string(),
                        before: b_proj.icon_color.clone(),
                        after: t_proj.icon_color.clone(),
                    });
                }
                if b_proj.sort_order != t_proj.sort_order {
                    field_changes.push(FieldDiff {
                        field: "sort_order".to_string(),
                        before: b_proj.sort_order.to_string(),
                        after: t_proj.sort_order.to_string(),
                    });
                }
                if !field_changes.is_empty() {
                    project_diffs.push(ProjectDiffEntry {
                        id: (*id).to_string(),
                        name: t_proj.name.clone(),
                        change_kind: DiffChangeKind::Modified,
                        field_changes,
                    });
                }
            } else {
                project_diffs.push(ProjectDiffEntry {
                    id: (*id).to_string(),
                    name: t_proj.name.clone(),
                    change_kind: DiffChangeKind::Added,
                    field_changes: Vec::new(),
                });
            }
        }

        for (id, b_proj) in &base_projects {
            if !target_projects.contains_key(id) {
                project_diffs.push(ProjectDiffEntry {
                    id: (*id).to_string(),
                    name: b_proj.name.clone(),
                    change_kind: DiffChangeKind::Removed,
                    field_changes: Vec::new(),
                });
            }
        }
        project_diffs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

        let base_domains: BTreeMap<&str, &DomainSnapshotItem> = base
            .domains
            .iter()
            .map(|d| (d.domain.as_str(), d))
            .collect();
        let target_domains: BTreeMap<&str, &DomainSnapshotItem> = target
            .domains
            .iter()
            .map(|d| (d.domain.as_str(), d))
            .collect();

        for (domain, t_dom) in &target_domains {
            if let Some(b_dom) = base_domains.get(domain) {
                let mut field_changes = Vec::new();
                if b_dom.expected_ip != t_dom.expected_ip {
                    field_changes.push(FieldDiff {
                        field: "expected_ip".to_string(),
                        before: b_dom.expected_ip.clone().unwrap_or_default(),
                        after: t_dom.expected_ip.clone().unwrap_or_default(),
                    });
                }
                if b_dom.assigned_route_id != t_dom.assigned_route_id {
                    field_changes.push(FieldDiff {
                        field: "assigned_route_id".to_string(),
                        before: b_dom.assigned_route_id.clone().unwrap_or_default(),
                        after: t_dom.assigned_route_id.clone().unwrap_or_default(),
                    });
                }
                if b_dom.assigned_project_id != t_dom.assigned_project_id {
                    field_changes.push(FieldDiff {
                        field: "assigned_project_id".to_string(),
                        before: b_dom.assigned_project_id.clone().unwrap_or_default(),
                        after: t_dom.assigned_project_id.clone().unwrap_or_default(),
                    });
                }
                if !field_changes.is_empty() {
                    domain_diffs.push(DomainDiffEntry {
                        domain: (*domain).to_string(),
                        change_kind: DiffChangeKind::Modified,
                        field_changes,
                    });
                }
            } else {
                domain_diffs.push(DomainDiffEntry {
                    domain: (*domain).to_string(),
                    change_kind: DiffChangeKind::Added,
                    field_changes: Vec::new(),
                });
            }
        }

        for domain in base_domains.keys() {
            if !target_domains.contains_key(domain) {
                domain_diffs.push(DomainDiffEntry {
                    domain: (*domain).to_string(),
                    change_kind: DiffChangeKind::Removed,
                    field_changes: Vec::new(),
                });
            }
        }
        domain_diffs.sort_by(|a, b| a.domain.cmp(&b.domain));
    }

    let projects_changed = project_diffs.len();
    let domains_changed = domain_diffs.len();

    let (caddyfile_hunks, caddyfile_lines_added, caddyfile_lines_removed) =
        compute_unified_line_diff(&base.caddyfile, &target.caddyfile, 3);
    let unified_caddyfile_diff =
        format_unified_diff(&meta.base_label, &meta.target_label, &caddyfile_hunks);

    let has_changes = !route_diffs.is_empty()
        || !project_diffs.is_empty()
        || !domain_diffs.is_empty()
        || !caddyfile_hunks.is_empty();

    ConfigDiffReport {
        base_label: meta.base_label,
        target_label: meta.target_label,
        base_hash: meta.base_hash,
        target_hash: meta.target_hash,
        base_timestamp_epoch_s: meta.base_timestamp_epoch_s,
        target_timestamp_epoch_s: meta.target_timestamp_epoch_s,
        has_changes,
        routes_added,
        routes_removed,
        routes_modified,
        projects_changed,
        domains_changed,
        caddyfile_lines_added,
        caddyfile_lines_removed,
        route_diffs,
        project_diffs,
        domain_diffs,
        caddyfile_hunks,
        unified_caddyfile_diff,
        includes_projects_and_domains,
        redacted_headers_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::models::{DomainName, HeaderDirection, HeaderRule, UpstreamTarget};

    fn sample_meta() -> ConfigDiffMeta {
        ConfigDiffMeta {
            base_label: "base".to_string(),
            target_label: "target".to_string(),
            base_hash: "hash1".to_string(),
            target_hash: "hash2".to_string(),
            base_timestamp_epoch_s: Some(100),
            target_timestamp_epoch_s: Some(200),
        }
    }

    #[test]
    fn test_identical_snapshots_produce_empty_diff() {
        let project = Project::new("Web", None, 100).unwrap();
        let route = Route::new(
            project.id,
            DomainName::parse("app.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::InternalCa,
            100,
        );
        let domain = DomainRegistryEntry::new(
            route.domain.clone(),
            None,
            Some(route.id),
            Some(project.id),
            None,
            100,
        );
        let (snap_a, _) = ManagedStateSnapshot::from_live_state(
            std::slice::from_ref(&project),
            std::slice::from_ref(&route),
            std::slice::from_ref(&domain),
            "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
        );
        let (snap_b, _) = ManagedStateSnapshot::from_live_state(
            &[project],
            &[route],
            &[domain],
            "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
        );

        let report = compute_config_diff(&snap_a, &snap_b, sample_meta(), 0);
        assert!(!report.has_changes);
        assert!(report.route_diffs.is_empty());
        assert!(report.project_diffs.is_empty());
        assert!(report.domain_diffs.is_empty());
        assert!(report.caddyfile_hunks.is_empty());
        assert!(report.unified_caddyfile_diff.is_empty());
        assert!(report.includes_projects_and_domains);
    }

    #[test]
    fn test_route_project_domain_diff_and_header_redaction() {
        let p1 = Project::new("Core API", Some("/srv/api".into()), 100).unwrap();
        let p2 = Project::new("Web App", None, 101).unwrap();

        let mut r_mod = Route::new(
            p1.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
            TlsMode::InternalCa,
            100,
        )
        .with_options(
            true,
            vec![
                HeaderRule::new(
                    "Authorization",
                    "Bearer SECRET_TOKEN_BEFORE",
                    HeaderDirection::Request,
                ),
                HeaderRule::new("X-Public", "alpha", HeaderDirection::Response),
            ],
        );
        r_mod.status = RouteStatus::Active;

        let r_removed = Route::new(
            p1.id,
            DomainName::parse("old.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 5000).unwrap(),
            TlsMode::Disabled,
            100,
        );

        let d1 = DomainRegistryEntry::new(
            r_mod.domain.clone(),
            None,
            Some(r_mod.id),
            Some(p1.id),
            None,
            100,
        );

        let (base_snap, red_base) = ManagedStateSnapshot::from_live_state(
            std::slice::from_ref(&p1),
            &[r_mod.clone(), r_removed],
            &[d1],
            "api.localhost {\n  reverse_proxy 127.0.0.1:4000\n}\nold.localhost {\n  reverse_proxy 127.0.0.1:5000\n}\n",
        );

        let mut p1_renamed = p1.clone();
        p1_renamed.name = "Core API v2".to_string();

        let mut r_mod_after = r_mod.clone();
        r_mod_after.project_id = p2.id;
        r_mod_after.target = UpstreamTarget::new("127.0.0.1", 4001).unwrap();
        r_mod_after.tls_mode = TlsMode::Disabled;
        r_mod_after.status = RouteStatus::Inactive;
        r_mod_after.websocket_support = false;
        r_mod_after.custom_headers = vec![
            HeaderRule::new("X-API-Key", "SUPER_SECRET_KEY", HeaderDirection::Request),
            HeaderRule::new("X-Public", "beta", HeaderDirection::Response),
        ];

        let r_added = Route::new(
            p2.id,
            DomainName::parse("new.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::InternalCa,
            200,
        );
        let d2 = DomainRegistryEntry::new(
            r_added.domain.clone(),
            Some("127.0.0.1".parse().unwrap()),
            Some(r_added.id),
            Some(p2.id),
            None,
            200,
        );

        let (target_snap, red_target) = ManagedStateSnapshot::from_live_state(
            &[p1_renamed, p2],
            &[r_mod_after, r_added],
            &[d2],
            "api.localhost {\n  reverse_proxy 127.0.0.1:4001\n}\nnew.localhost {\n  reverse_proxy 127.0.0.1:8080\n}\n",
        );

        let serialized_base = serde_json::to_string(&base_snap).unwrap();
        let serialized_target = serde_json::to_string(&target_snap).unwrap();
        assert!(!serialized_base.contains("SECRET_TOKEN_BEFORE"));
        assert!(!serialized_target.contains("SUPER_SECRET_KEY"));
        assert_eq!(red_base, 1);
        assert_eq!(red_target, 1);

        let report = compute_config_diff(
            &base_snap,
            &target_snap,
            sample_meta(),
            red_base + red_target,
        );
        assert!(report.has_changes);
        assert_eq!(report.routes_added, 1);
        assert_eq!(report.routes_removed, 1);
        assert_eq!(report.routes_modified, 1);
        assert_eq!(report.projects_changed, 2);
        assert_eq!(report.domains_changed, 2);
        assert_eq!(report.redacted_headers_count, 2);
        assert!(report.caddyfile_lines_added > 0);
        assert!(report.caddyfile_lines_removed > 0);
        assert!(report
            .unified_caddyfile_diff
            .contains("--- base\n+++ target\n"));

        let mod_entry = report
            .route_diffs
            .iter()
            .find(|r| r.domain == "api.localhost")
            .unwrap();
        let fields: Vec<&str> = mod_entry
            .field_changes
            .iter()
            .map(|f| f.field.as_str())
            .collect();
        assert_eq!(
            fields,
            vec![
                "target",
                "tls_mode",
                "status",
                "websocket_support",
                "project_id",
                "custom_headers"
            ]
        );
        let serialized_report = serde_json::to_string(&report).unwrap();
        assert!(!serialized_report.contains("SECRET_TOKEN_BEFORE"));
        assert!(!serialized_report.contains("SUPER_SECRET_KEY"));
    }

    #[test]
    fn test_legacy_routes_only_snapshot_skips_project_and_domain_diffs() {
        let p = Project::new("App", None, 100).unwrap();
        let r = Route::new(
            p.id,
            DomainName::parse("app.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::InternalCa,
            100,
        );
        let d = DomainRegistryEntry::new(r.domain.clone(), None, Some(r.id), Some(p.id), None, 100);

        let (legacy_base, _) = ManagedStateSnapshot::from_routes_only(
            std::slice::from_ref(&r),
            "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
        );
        let (live_target, _) = ManagedStateSnapshot::from_live_state(
            &[p],
            &[r],
            &[d],
            "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
        );

        let report = compute_config_diff(&legacy_base, &live_target, sample_meta(), 0);
        assert!(!report.includes_projects_and_domains);
        assert!(!report.has_changes);
        assert!(report.project_diffs.is_empty());
        assert!(report.domain_diffs.is_empty());
    }

    #[test]
    fn test_unified_diff_max_lines_fallback_guard() {
        let big_before = (0..=MAX_DIFF_LINES)
            .map(|i| format!("line-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let big_after = format!("{big_before}\nextra-line");
        let (hunks, added, removed) = compute_unified_line_diff(&big_before, &big_after, 3);
        assert_eq!(hunks.len(), 1);
        assert_eq!(removed, MAX_DIFF_LINES + 1);
        assert_eq!(added, MAX_DIFF_LINES + 2);
    }

    #[test]
    fn test_redact_caddyfile_sensitive_headers_single_and_block() {
        let raw = "\
app.localhost {
    reverse_proxy 127.0.0.1:4000 {
        header_up Authorization \"Bearer TOP_SECRET_1\"
        header_down +Set-Cookie \"sid=SECRET_COOKIE\"
        header_up X-Public \"visible-value\"
    }
    header @api X-API-Key \"SECRET_MATCHER\"
    header {
        Authorization \"Bearer BLOCK_SECRET\"
        X-Custom \"public-block-val\"
    }
}
";
        let redacted = redact_caddyfile_sensitive_headers(raw);
        assert!(!redacted.contains("TOP_SECRET_1"));
        assert!(!redacted.contains("SECRET_COOKIE"));
        assert!(!redacted.contains("SECRET_MATCHER"));
        assert!(!redacted.contains("BLOCK_SECRET"));
        assert!(redacted.contains("header_up Authorization \"[REDACTED]\""));
        assert!(redacted.contains("header_down +Set-Cookie \"[REDACTED]\""));
        assert!(redacted.contains("header @api X-API-Key \"[REDACTED]\""));
        assert!(redacted.contains("Authorization \"[REDACTED]\""));
        assert!(redacted.contains("header_up X-Public \"visible-value\""));
        assert!(redacted.contains("X-Custom \"public-block-val\""));
    }

    #[test]
    fn test_unified_line_diff_hunks_crlf_and_usize_max_context() {
        let before_crlf = "l1\r\nl2\r\nl3\r\nl4\r\nl5\r\nl6\r\nl7\r\nl8\r\nl9\r\nl10\r\n";
        let after_lf = "l1\nl2-mod\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10-mod\n";
        let (hunks, added, removed) = compute_unified_line_diff(before_crlf, after_lf, 1);
        assert_eq!(
            hunks.len(),
            2,
            "separated edits with context=1 should form 2 hunks"
        );
        assert_eq!(added, 2);
        assert_eq!(removed, 2);

        // Overflow safety with usize::MAX context_lines
        let (safe_hunks, _, _) = compute_unified_line_diff("a\n", "b\n", usize::MAX);
        assert_eq!(safe_hunks.len(), 1);

        // Pure addition header formatting: old_start=0, old_count=0
        let (pure_add, a2, r2) = compute_unified_line_diff("", "hello\n", 3);
        assert_eq!((a2, r2), (1, 0));
        assert_eq!(pure_add[0].old_start, 0);
        assert_eq!(pure_add[0].old_count, 0);
        assert_eq!(pure_add[0].new_start, 1);
        assert_eq!(pure_add[0].new_count, 1);
    }

    #[test]
    fn test_redact_caddy_json_http_headers_preserves_load_files_paths() {
        let mut root = serde_json::json!({
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "routes": [{
                                "handle": [{
                                    "handler": "subroute",
                                    "routes": [{
                                        "handle": [{
                                            "handler": "reverse_proxy",
                                            "headers": {
                                                "request": {
                                                    "set": {
                                                        "Authorization": ["Bearer SUPER_SECRET_TOKEN"],
                                                        "X-Public": ["hello"]
                                                    }
                                                },
                                                "response": {
                                                    "add": {
                                                        "Set-Cookie": ["sid=secret-cookie"]
                                                    }
                                                }
                                            }
                                        }]
                                    }]
                                }]
                            }]
                        }
                    }
                },
                "tls": {
                    "certificates": {
                        "load_files": [{
                            "certificate": "/certs/cert-1.crt",
                            "key": "/runtime/tls/cert-1.key"
                        }]
                    }
                }
            }
        });

        assert!(redact_caddy_json_http_headers(&mut root));
        let rendered = root.to_string();
        assert!(!rendered.contains("SUPER_SECRET_TOKEN"));
        assert!(!rendered.contains("secret-cookie"));
        assert!(rendered.contains("hello"));
        assert_eq!(
            root["apps"]["tls"]["certificates"]["load_files"][0]["key"],
            "/runtime/tls/cert-1.key"
        );
    }

    #[test]
    fn test_redact_wildcard_path_question_and_static_response_headers() {
        let cf = "\
app.localhost {
    header * Authorization \"Bearer WILDCARD_SECRET\"
    header /api/* X-Api-Key \"PATH_SECRET\"
    header ?Authorization \"Bearer DEFAULT_SECRET\"
}
";
        let redacted_cf = redact_caddyfile_sensitive_headers(cf);
        assert!(!redacted_cf.contains("WILDCARD_SECRET"));
        assert!(!redacted_cf.contains("PATH_SECRET"));
        assert!(!redacted_cf.contains("DEFAULT_SECRET"));
        assert!(redacted_cf.contains("header * Authorization \"[REDACTED]\""));
        assert!(redacted_cf.contains("header /api/* X-Api-Key \"[REDACTED]\""));
        assert!(redacted_cf.contains("header ?Authorization \"[REDACTED]\""));

        let mut static_resp = serde_json::json!({
            "apps": {
                "http": {
                    "servers": {
                        "locops": {
                            "routes": [{
                                "handle": [{
                                    "handler": "static_response",
                                    "status_code": 200,
                                    "headers": {
                                        "Set-Cookie": ["sid=top-secret-cookie"],
                                        "X-Safe": ["ok"]
                                    }
                                }]
                            }]
                        }
                    }
                }
            }
        });
        assert!(redact_caddy_json_http_headers(&mut static_resp));
        let rendered = static_resp.to_string();
        assert!(!rendered.contains("top-secret-cookie"));
        assert!(rendered.contains("ok"));
    }
}
