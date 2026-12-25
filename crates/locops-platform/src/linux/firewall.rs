//! Linux Firewall discovery adapter querying iptables -S.

use std::process::Command;

use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::FirewallRule;
use locops_core::ports::FirewallDiscoveryPort;

pub use crate::firewall_parsers::parse_iptables_output;
use crate::process_exec::{run_command_with_timeout, DEFAULT_COMMAND_TIMEOUT};

/// Native Linux Firewall adapter implementing discovery via iptables -S.
#[derive(Debug, Clone, Default)]
pub struct LinuxFirewallAdapter;

impl LinuxFirewallAdapter {
    /// Creates a new Linux firewall adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl FirewallDiscoveryPort for LinuxFirewallAdapter {
    fn list_rules(&self) -> Result<Vec<FirewallRule>, AppError> {
        let iptables_bin = super::resolve_root_owned_system_binary(
            &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
            "iptables",
        )?;
        let mut cmd = Command::new(&iptables_bin);
        cmd.arg("-S");
        let output = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT)?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(AppError::platform(format!(
                "Failed to list iptables rules: {stderr}"
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_iptables_output(&stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::firewall::FirewallAction;
    use locops_core::domain::helper::{RuleDirection, TransportProtocol};

    #[test]
    fn test_parse_iptables_rules() {
        let output = r#"
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-N DOCKER
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "LocOps: locops-caddy-https" -j ACCEPT
-A OUTPUT -p udp -m udp --dport 53 -m comment --comment 'LocOps: locops-outbound-dns' -j ACCEPT
-A INPUT -p tcp -m tcp --dport 80 -j DROP
-A INPUT -m comment --comment locops-unquoted -j ACCEPT
"#;

        let rules = parse_iptables_output(output);
        assert_eq!(rules.len(), 4);

        assert_eq!(rules[0].name, "LocOps: locops-caddy-https");
        assert_eq!(rules[0].direction, RuleDirection::Inbound);
        assert_eq!(rules[0].action, FirewallAction::Allow);
        assert_eq!(rules[0].protocol, Some(TransportProtocol::Tcp));
        assert_eq!(rules[0].local_ports.as_deref(), Some("443"));
        assert!(rules[0].enabled);

        assert_eq!(rules[1].name, "LocOps: locops-outbound-dns");
        assert_eq!(rules[1].direction, RuleDirection::Outbound);
        assert_eq!(rules[1].action, FirewallAction::Allow);
        assert_eq!(rules[1].protocol, Some(TransportProtocol::Udp));
        assert_eq!(rules[1].local_ports.as_deref(), Some("53"));

        assert!(rules[2].name.contains("INPUT"));
        assert_eq!(rules[2].direction, RuleDirection::Inbound);
        assert_eq!(rules[2].action, FirewallAction::Block);

        assert_eq!(rules[3].name, "locops-unquoted");
        assert_eq!(rules[3].direction, RuleDirection::Inbound);
        assert_eq!(rules[3].action, FirewallAction::Allow);
    }
}
