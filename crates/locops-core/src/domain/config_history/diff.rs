use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::domain::models::{RouteStatus, TlsMode};

use super::snapshot::{
    DomainSnapshotItem, ManagedStateSnapshot, ProjectSnapshotItem, RouteSnapshotItem,
};

/// Upper bound on total lines for full LCS line diff before falling back to a single replace hunk.
pub(super) const MAX_DIFF_LINES: usize = 2000;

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
