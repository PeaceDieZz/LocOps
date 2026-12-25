//! Linux Firewall privileged management engine executing scoped rules via `iptables`.

use std::process::Command;

use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::{
    FirewallOperationKind, FirewallTransitionRecord, ScopedFirewallRule,
};
use locops_core::domain::helper::{
    FirewallAction, FirewallProfile, HelperError, HelperErrorCode, RuleDirection, TransportProtocol,
};
use locops_core::ports::FirewallManagerPort;
use serde::{Deserialize, Serialize};

pub use crate::firewall_parsers::LOCOPS_RULE_PREFIX;
use crate::firewall_parsers::{
    build_iptables_delete_args, build_iptables_restore_args, format_locops_rule_comment,
    format_locops_rule_name, iptables_line_matches_rule_id, parse_iptables_scoped_rule,
};
use crate::process_exec::{run_command_with_timeout, DEFAULT_COMMAND_TIMEOUT};

/// Firewall rule snapshot representing the captured state before or after mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSnapshot {
    pub rule_name: String,
    pub exists: bool,
    pub raw_details: Option<String>,
}

/// Detailed outcome of a privileged firewall operation on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallExecutionOutcome {
    pub rule_name: String,
    pub before_state: FirewallRuleSnapshot,
    pub after_state: FirewallRuleSnapshot,
    pub rollback_attempted: bool,
    pub rollback_succeeded: bool,
}

/// Native Linux Firewall manager executing scoped rule modifications via `iptables`.
#[derive(Debug, Clone, Default)]
pub struct LinuxFirewallManager;

impl LinuxFirewallManager {
    /// Creates a new Linux Firewall manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Formats the fully qualified rule comment with the LocOps prefix.
    #[must_use]
    pub fn format_rule_comment(rule_id: &str) -> String {
        format_locops_rule_name(rule_id)
    }

    /// Determines the iptables chain based on rule direction.
    #[must_use]
    pub fn chain_for_direction(direction: RuleDirection) -> &'static str {
        match direction {
            RuleDirection::Inbound => "INPUT",
            RuleDirection::Outbound => "OUTPUT",
        }
    }

    /// Builds command arguments for prepending a scoped firewall rule via `iptables -I`.
    ///
    /// Full-port `Block` rules omit `-s` so traffic is dropped for all remote IPs while
    /// preserving any IP allowlist inside the rule comment for later `Allow` restoration.
    #[must_use]
    pub fn build_add_rule_args(
        rule_id: &str,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        remote_ips: &[String],
    ) -> Vec<String> {
        let chain = Self::chain_for_direction(direction);
        let comment = if action == FirewallAction::Block {
            format_locops_rule_comment(rule_id, remote_ips)
        } else {
            Self::format_rule_comment(rule_id)
        };
        let proto_str = match protocol {
            TransportProtocol::Tcp => "tcp",
            TransportProtocol::Udp => "udp",
        };
        let target = match action {
            FirewallAction::Allow => "ACCEPT",
            FirewallAction::Block => "DROP",
        };

        let mut args = vec![
            "-I".to_string(),
            chain.to_string(),
            "-p".to_string(),
            proto_str.to_string(),
            "--dport".to_string(),
            port.to_string(),
        ];

        if action == FirewallAction::Allow && !remote_ips.is_empty() {
            let ip_flag = if direction == RuleDirection::Outbound {
                "-d"
            } else {
                "-s"
            };
            args.push(ip_flag.to_string());
            args.push(remote_ips.join(","));
        }

        args.extend([
            "-m".to_string(),
            "comment".to_string(),
            "--comment".to_string(),
            comment,
            "-j".to_string(),
            target.to_string(),
        ]);

        args
    }

    /// Invokes `iptables` directly with argument array and bounded timeout (never through shell).
    fn run_iptables(&self, args: &[String]) -> Result<String, HelperError> {
        let iptables_bin = super::resolve_root_owned_system_binary(
            &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
            "iptables",
        )
        .map_err(|e| HelperError::new(HelperErrorCode::ExecutionFailed, e.message))?;
        let mut cmd = Command::new(&iptables_bin);
        cmd.args(args);
        let output = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to invoke iptables {:?}: {e}", args),
            )
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("iptables {:?} failed: {stderr}", args),
            ));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Invokes `ip6tables` when available on the host, returning `Ok(None)` if not installed.
    fn run_ip6tables(&self, args: &[String]) -> Result<Option<String>, HelperError> {
        let candidates = [
            "/usr/sbin/ip6tables",
            "/sbin/ip6tables",
            "/usr/bin/ip6tables",
        ];
        if !candidates.iter().any(|p| std::path::Path::new(p).exists()) {
            return Ok(None);
        }
        let ip6tables_bin = super::resolve_root_owned_system_binary(&candidates, "ip6tables")
            .map_err(|e| HelperError::new(HelperErrorCode::ExecutionFailed, e.message))?;
        let mut cmd = Command::new(&ip6tables_bin);
        cmd.args(args);
        let output = run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to invoke ip6tables {:?}: {e}", args),
            )
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("ip6tables {:?} failed: {stderr}", args),
            ));
        }

        Ok(Some(String::from_utf8_lossy(&output.stdout).to_string()))
    }

    /// Inspects whether a specific rule currently exists in Linux `iptables` by exact comment match.
    pub fn query_rule(&self, rule_id: &str) -> Result<FirewallRuleSnapshot, HelperError> {
        let comment = Self::format_rule_comment(rule_id);
        let mut matching_details = None;
        let mut exists = false;

        for chain in &["INPUT", "OUTPUT"] {
            let args = vec!["-S".to_string(), (*chain).to_string()];
            let stdout = self.run_iptables(&args)?;
            for line in stdout.lines() {
                if iptables_line_matches_rule_id(line, rule_id) {
                    exists = true;
                    matching_details = Some(line.to_string());
                    break;
                }
            }
            if exists {
                break;
            }
        }

        Ok(FirewallRuleSnapshot {
            rule_name: comment,
            exists,
            raw_details: matching_details,
        })
    }

    /// Removes all rules across INPUT and OUTPUT (both IPv4 and IPv6) whose `--comment` matches the exact rule ID.
    fn remove_matching_rules(&self, rule_id: &str) -> Result<(), HelperError> {
        for chain in &["INPUT", "OUTPUT"] {
            let args = vec!["-S".to_string(), (*chain).to_string()];
            let stdout = self.run_iptables(&args)?;
            for line in stdout.lines() {
                if iptables_line_matches_rule_id(line, rule_id) {
                    if let Some(delete_args) = build_iptables_delete_args(line) {
                        self.run_iptables(&delete_args)?;
                    }
                }
            }
            if let Some(stdout6) = self.run_ip6tables(&args)? {
                for line in stdout6.lines() {
                    if iptables_line_matches_rule_id(line, rule_id) {
                        if let Some(delete_args) = build_iptables_delete_args(line) {
                            let _ = self.run_ip6tables(&delete_args)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Restores the exact prior baseline state during a failure/rollback.
    pub(crate) fn restore_baseline(&self, rule_id: &str, before: &FirewallRuleSnapshot) -> bool {
        if before.exists {
            let _ = self.remove_matching_rules(rule_id);
            if let Some(ref raw_line) = before.raw_details {
                if let Some(restore_args) = build_iptables_restore_args(raw_line) {
                    if self.run_iptables(&restore_args).is_err() {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            self.query_rule(rule_id).map(|s| s.exists).unwrap_or(false)
        } else {
            let _ = self.remove_matching_rules(rule_id);
            self.query_rule(rule_id).map(|s| !s.exists).unwrap_or(false)
        }
    }

    /// Removes an existing firewall rule matching the specified rule ID.
    pub fn remove_rule(&self, rule_id: &str) -> Result<FirewallExecutionOutcome, HelperError> {
        let comment = Self::format_rule_comment(rule_id);
        let before_state = self.query_rule(rule_id)?;

        if !before_state.exists {
            return Ok(FirewallExecutionOutcome {
                rule_name: comment,
                before_state: before_state.clone(),
                after_state: before_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        if let Err(err) = self.remove_matching_rules(rule_id) {
            let rollback_ok = self.restore_baseline(rule_id, &before_state);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to delete iptables rule with comment '{comment}': {}",
                    err.message
                ),
            )
            .with_rollback(true, rollback_ok));
        }

        let after_state = self.query_rule(rule_id)?;
        if after_state.exists {
            let rollback_ok = self.restore_baseline(rule_id, &before_state);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to verify deletion of iptables rule with comment '{comment}'"),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(FirewallExecutionOutcome {
            rule_name: comment,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Applies a scoped firewall rule (idempotently replacing prior rule if present).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rule(
        &self,
        rule_id: &str,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        _profile: Option<FirewallProfile>,
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        let comment = Self::format_rule_comment(rule_id);
        let before_state = self.query_rule(rule_id)?;

        if before_state.exists {
            if let Err(err) = self.remove_matching_rules(rule_id) {
                let rollback_ok = self.restore_baseline(rule_id, &before_state);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to clear existing iptables rule '{comment}': {}",
                        err.message
                    ),
                )
                .with_rollback(true, rollback_ok));
            }
        }

        let (ipv6_ips, ipv4_ips): (Vec<String>, Vec<String>) =
            remote_ips.iter().cloned().partition(|ip| ip.contains(':'));

        if !(action == FirewallAction::Allow && !remote_ips.is_empty() && ipv4_ips.is_empty()) {
            let add_args =
                Self::build_add_rule_args(rule_id, direction, action, protocol, port, &ipv4_ips);
            if let Err(e) = self.run_iptables(&add_args) {
                let rollback_ok = self.restore_baseline(rule_id, &before_state);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to apply iptables rule: {}", e.message),
                )
                .with_rollback(true, rollback_ok));
            }
        }

        if action == FirewallAction::Block || remote_ips.is_empty() || !ipv6_ips.is_empty() {
            let add_args_v6 =
                Self::build_add_rule_args(rule_id, direction, action, protocol, port, &ipv6_ips);
            if let Err(e) = self.run_ip6tables(&add_args_v6) {
                let rollback_ok = self.restore_baseline(rule_id, &before_state);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to apply ip6tables rule: {}", e.message),
                )
                .with_rollback(true, rollback_ok));
            }
        }

        let after_state = self.query_rule(rule_id)?;
        if !after_state.exists {
            let rollback_ok = self.restore_baseline(rule_id, &before_state);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to verify iptables rule with comment '{comment}' after adding"),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(FirewallExecutionOutcome {
            rule_name: comment,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }
}

fn snapshot_to_scoped_rule(
    rule_id: &str,
    snapshot: &FirewallRuleSnapshot,
) -> Option<ScopedFirewallRule> {
    if !snapshot.exists {
        return None;
    }
    let raw = snapshot.raw_details.as_deref()?;
    parse_iptables_scoped_rule(rule_id, raw)
}

impl FirewallManagerPort for LinuxFirewallManager {
    fn query_scoped_rule(&self, rule_id: &str) -> Result<Option<ScopedFirewallRule>, AppError> {
        let snapshot = self
            .query_rule(rule_id)
            .map_err(|e| AppError::platform(e.message))?;
        Ok(snapshot_to_scoped_rule(rule_id, &snapshot))
    }

    fn apply_scoped_rule(
        &self,
        rule: &ScopedFirewallRule,
    ) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let outcome = self
            .apply_rule(
                &rule.rule_id,
                rule.direction,
                rule.action,
                rule.protocol,
                rule.port,
                rule.profile,
                &rule.remote_ips,
            )
            .map_err(|e| AppError::platform(e.message))?;

        let before_rule = snapshot_to_scoped_rule(&rule.rule_id, &outcome.before_state);
        let observed_rule = snapshot_to_scoped_rule(&rule.rule_id, &outcome.after_state);

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Apply,
            rule_id: rule.rule_id.clone(),
            before_rule,
            target_rule: Some(rule.clone()),
            observed_rule,
            success: true,
            rollback_attempted: outcome.rollback_attempted,
            rollback_succeeded: outcome.rollback_succeeded,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }

    fn remove_scoped_rule(&self, rule_id: &str) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let outcome = self
            .remove_rule(rule_id)
            .map_err(|e| AppError::platform(e.message))?;

        let before_rule = snapshot_to_scoped_rule(rule_id, &outcome.before_state);
        let observed_rule = snapshot_to_scoped_rule(rule_id, &outcome.after_state);

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Remove,
            rule_id: rule_id.to_string(),
            before_rule,
            target_rule: None,
            observed_rule,
            success: true,
            rollback_attempted: outcome.rollback_attempted,
            rollback_succeeded: outcome.rollback_succeeded,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }
}
