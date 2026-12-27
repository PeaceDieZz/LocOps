use serde::{Deserialize, Serialize};

use crate::application::diagnostics_service::redact_route_headers_for_bundle;
use crate::domain::dns::{DomainKind, DomainRegistryEntry};
use crate::domain::firewall::FirewallAction;
use crate::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
use crate::domain::models::{Project, Route, RouteStatus, TlsMode};

use super::redaction::redact_caddyfile_sensitive_headers;

/// Current schema version for serialized `ManagedStateSnapshot` payloads.
pub const MANAGED_STATE_SCHEMA_VERSION: u32 = 1;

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
