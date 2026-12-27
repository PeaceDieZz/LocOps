//! Pure domain models and deterministic diff engine for Configuration History & Diff (LOC-0070).
//!
//! Security & privacy invariants:
//! - Private TLS keys and SecretStore values are never included in `ManagedStateSnapshot`.
//! - Custom route header values are redacted via `redact_route_headers_for_bundle` before
//!   persisting snapshots or computing diffs.

mod diff;
mod redaction;
mod snapshot;

pub use diff::{
    compute_config_diff, compute_unified_line_diff, format_unified_diff, ConfigDiffMeta,
    ConfigDiffReport, DiffChangeKind, DiffHunk, DiffLine, DomainDiffEntry, FieldDiff, LineDiffKind,
    ProjectDiffEntry, RouteDiffEntry,
};
pub use redaction::{
    is_sensitive_header_name, redact_caddy_json_http_headers, redact_caddyfile_sensitive_headers,
    redact_preserved_directive, redact_route_sensitive_headers,
};
pub use snapshot::{
    DomainSnapshotItem, ManagedStateSnapshot, ProjectSnapshotItem, RouteFirewallRuleSnapshot,
    RouteSnapshotItem, MANAGED_STATE_SCHEMA_VERSION,
};

#[cfg(test)]
#[allow(unused_imports)]
use crate::domain::models::{Project, Route, RouteStatus, TlsMode};
#[cfg(test)]
#[allow(unused_imports)]
use diff::MAX_DIFF_LINES;

#[cfg(test)]
mod tests;
