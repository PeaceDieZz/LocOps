//! Windows Firewall discovery adapter enumerating rules via Win32 COM `INetFwPolicy2`.

use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::FirewallRule;
use locops_core::ports::FirewallDiscoveryPort;

use super::firewall_manager::enum_fw_rules;

/// Native Windows Firewall discovery adapter using COM `INetFwPolicy2`.
#[derive(Debug, Clone, Default)]
pub struct WindowsFirewallAdapter;

impl WindowsFirewallAdapter {
    /// Creates a new Windows Firewall discovery adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl FirewallDiscoveryPort for WindowsFirewallAdapter {
    fn list_rules(&self) -> Result<Vec<FirewallRule>, AppError> {
        enum_fw_rules()
    }
}
