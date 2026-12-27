//! Firewall and port management IPC command handlers (LOC-0053).

mod dto;
mod gateway_ports;
mod rules;

use std::sync::Arc;

use locops_core::application::firewall_service::FirewallService;
use locops_platform::{NativeFirewallDiscovery, NativeFirewallManager};

#[cfg(not(test))]
pub(super) use dto::{parse_firewall_profile, parse_firewall_profiles};
pub use dto::{
    CreateFirewallRulePayload, DiscoveredFirewallRuleDto, ExternalFirewallConflictDto,
    FirewallActionDto, FirewallRulesResponse, GatewayPortState, GatewayPortsStatus,
    ManagedFirewallRuleDto, RouteFirewallSyncOutcome,
};
pub use gateway_ports::{
    handle_close_gateway_ports, handle_close_gateway_ports_with_caddy,
    handle_get_gateway_ports_status, handle_get_gateway_ports_status_with_caddy,
    handle_open_gateway_ports, handle_open_gateway_ports_with_profiles,
};
#[cfg(not(test))]
pub use rules::emit_route_firewall_sync_events;
pub use rules::{
    collect_all_route_firewall_snapshots_for_storage, collect_route_firewall_snapshots,
    handle_apply_firewall_rule, handle_check_port_status, handle_list_firewall_rules,
    handle_remove_firewall_rule, handle_toggle_firewall_rule_action,
    is_rule_strictly_bound_to_routes, remove_route_bound_firewall_rules,
    restore_missing_route_firewall_rules, sync_active_snapshot_firewall_rules,
    sync_route_bound_firewall_rules,
};

#[cfg(test)]
#[allow(unused_imports)]
use locops_core::domain::firewall::{FirewallAction, FirewallRule, ScopedFirewallRule};
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
#[cfg(test)]
#[allow(unused_imports)]
use locops_storage::SqliteStorage;
#[cfg(test)]
#[allow(unused_imports)]
use std::path::Path;
#[cfg(test)]
#[allow(unused_imports)]
use std::sync::Arc as StdArc;

/// Type alias for the native FirewallService backed by host platform discovery and manager.
pub type NativeFirewallService = FirewallService<NativeFirewallManager, NativeFirewallDiscovery>;

/// Creates a new native FirewallService.
#[must_use]
pub fn create_native_firewall_service() -> NativeFirewallService {
    FirewallService::new(
        Arc::new(NativeFirewallManager::new()),
        Arc::new(NativeFirewallDiscovery::new()),
    )
}

#[cfg(test)]
#[path = "../tests.rs"]
mod tests;
