//! Application service orchestrating safe firewall rule mutations, transitions, and rollback.

use std::sync::{Arc, Mutex};

use crate::domain::app_error::AppError;
use crate::domain::firewall::{
    FirewallAction, FirewallOperationKind, FirewallRule, FirewallTransitionRecord,
    ScopedFirewallRule,
};
use crate::ports::{FirewallDiscoveryPort, FirewallManagerPort};

/// Use-case service coordinating safe firewall rule inspection, transitions, and rollbacks.
#[derive(Debug, Clone)]
pub struct FirewallService<M: FirewallManagerPort, D: FirewallDiscoveryPort> {
    manager: Arc<M>,
    discovery: Arc<D>,
    transition_history: Arc<Mutex<Vec<FirewallTransitionRecord>>>,
}

impl<M: FirewallManagerPort, D: FirewallDiscoveryPort> FirewallService<M, D> {
    /// Creates a new FirewallService.
    #[must_use]
    pub fn new(manager: Arc<M>, discovery: Arc<D>) -> Self {
        Self {
            manager,
            discovery,
            transition_history: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Lists active firewall rules discovered from the host operating system.
    pub fn list_rules(&self) -> Result<Vec<FirewallRule>, AppError> {
        self.discovery.list_rules()
    }

    /// Queries the current state of a LocOps-managed scoped rule.
    pub fn query_scoped_rule(&self, rule_id: &str) -> Result<Option<ScopedFirewallRule>, AppError> {
        Self::validate_rule_id(rule_id)?;
        self.manager.query_scoped_rule(rule_id)
    }

    /// Applies a scoped firewall rule (creating or updating).
    pub fn apply_rule(
        &self,
        mut rule: ScopedFirewallRule,
    ) -> Result<FirewallTransitionRecord, AppError> {
        rule.remote_ips = Self::normalize_remote_ips(&rule.remote_ips)?;
        Self::validate_scoped_rule(&rule)?;

        let before_result = self.manager.query_scoped_rule(&rule.rule_id);
        let before = before_result.as_ref().ok().cloned().flatten();

        match self.manager.apply_scoped_rule(&rule) {
            Ok(outcome) => {
                self.record_transition(outcome.clone());
                Ok(outcome)
            }
            Err(err) => {
                let observed_result = self.manager.query_scoped_rule(&rule.rule_id);
                let observed = observed_result.as_ref().ok().cloned().flatten();
                let rollback_succeeded =
                    matches!((&before_result, &observed_result), (Ok(b), Ok(o)) if b == o);
                let record = FirewallTransitionRecord {
                    operation: FirewallOperationKind::Apply,
                    rule_id: rule.rule_id.clone(),
                    before_rule: before,
                    target_rule: Some(rule),
                    observed_rule: observed,
                    success: false,
                    rollback_attempted: true,
                    rollback_succeeded,
                    timestamp_epoch_s: current_epoch_s(),
                    error_message: Some(err.to_string()),
                };
                self.record_transition(record);
                Err(err)
            }
        }
    }

    /// Applies multiple scoped firewall rules atomically as a batch (minimizing elevation prompts).
    pub fn apply_rules_batch(
        &self,
        mut rules: Vec<ScopedFirewallRule>,
    ) -> Result<Vec<FirewallTransitionRecord>, AppError> {
        if rules.is_empty() {
            return Ok(Vec::new());
        }
        for rule in &mut rules {
            rule.remote_ips = Self::normalize_remote_ips(&rule.remote_ips)?;
            Self::validate_scoped_rule(rule)?;
        }

        let outcomes = self.manager.apply_scoped_rules_batch(&rules)?;
        for outcome in &outcomes {
            self.record_transition(outcome.clone());
        }
        Ok(outcomes)
    }

    /// Removes a LocOps-managed firewall rule.
    pub fn remove_rule(&self, rule_id: &str) -> Result<FirewallTransitionRecord, AppError> {
        Self::validate_rule_id(rule_id)?;

        let before_result = self.manager.query_scoped_rule(rule_id);
        let before = before_result.as_ref().ok().cloned().flatten();

        match self.manager.remove_scoped_rule(rule_id) {
            Ok(outcome) => {
                self.record_transition(outcome.clone());
                Ok(outcome)
            }
            Err(err) => {
                let observed_result = self.manager.query_scoped_rule(rule_id);
                let observed = observed_result.as_ref().ok().cloned().flatten();
                let rollback_succeeded =
                    matches!((&before_result, &observed_result), (Ok(b), Ok(o)) if b == o);
                let record = FirewallTransitionRecord {
                    operation: FirewallOperationKind::Remove,
                    rule_id: rule_id.to_string(),
                    before_rule: before,
                    target_rule: None,
                    observed_rule: observed,
                    success: false,
                    rollback_attempted: true,
                    rollback_succeeded,
                    timestamp_epoch_s: current_epoch_s(),
                    error_message: Some(err.to_string()),
                };
                self.record_transition(record);
                Err(err)
            }
        }
    }

    /// Safely transitions an existing rule's action (Allow <-> Block).
    pub fn toggle_action(
        &self,
        rule_id: &str,
        target_action: FirewallAction,
    ) -> Result<FirewallTransitionRecord, AppError> {
        let existing = self
            .query_scoped_rule(rule_id)?
            .ok_or_else(|| AppError::not_found(format!("Firewall rule '{rule_id}' not found")))?;

        if existing.action == target_action {
            let record = FirewallTransitionRecord {
                operation: FirewallOperationKind::Apply,
                rule_id: rule_id.to_string(),
                before_rule: Some(existing.clone()),
                target_rule: Some(existing.clone()),
                observed_rule: Some(existing),
                success: true,
                rollback_attempted: false,
                rollback_succeeded: false,
                timestamp_epoch_s: current_epoch_s(),
                error_message: None,
            };
            return Ok(record);
        }

        let mut candidate = existing;
        candidate.action = target_action;
        self.apply_rule(candidate)
    }

    /// Safely updates an existing rule's remote source IP scope.
    pub fn update_remote_ips(
        &self,
        rule_id: &str,
        remote_ips: Vec<String>,
    ) -> Result<FirewallTransitionRecord, AppError> {
        let existing = self
            .query_scoped_rule(rule_id)?
            .ok_or_else(|| AppError::not_found(format!("Firewall rule '{rule_id}' not found")))?;

        let mut candidate = existing;
        candidate.remote_ips = remote_ips;
        self.apply_rule(candidate)
    }

    /// Returns recorded transition audit history.
    #[must_use]
    pub fn get_transition_history(&self) -> Vec<FirewallTransitionRecord> {
        self.transition_history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_transition(&self, record: FirewallTransitionRecord) {
        if let Ok(mut hist) = self.transition_history.lock() {
            hist.push(record);
        }
    }

    /// Validates the format of a rule identifier.
    pub fn validate_rule_id(rule_id: &str) -> Result<(), AppError> {
        if rule_id != rule_id.trim() {
            return Err(AppError::validation(
                "Rule ID cannot contain leading or trailing whitespace",
            ));
        }
        if rule_id.is_empty() {
            return Err(AppError::validation("Rule ID cannot be empty"));
        }
        if rule_id.len() > 64 {
            return Err(AppError::validation("Rule ID cannot exceed 64 characters"));
        }
        if !rule_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AppError::validation(
                "Rule ID must only contain alphanumeric characters, hyphens, and underscores",
            ));
        }
        Ok(())
    }

    /// Validates scoped rule invariants.
    pub fn validate_scoped_rule(rule: &ScopedFirewallRule) -> Result<(), AppError> {
        Self::validate_rule_id(&rule.rule_id)?;

        if rule.display_name.trim().is_empty() || rule.display_name.len() > 128 {
            return Err(AppError::validation(
                "Display name must be between 1 and 128 characters",
            ));
        }

        if rule.port == 0 {
            return Err(AppError::validation("Port 0 is invalid for firewall rules"));
        }

        for ip in &rule.remote_ips {
            Self::validate_ip_or_cidr(ip)?;
        }

        Ok(())
    }

    /// Validates and normalizes an IP address or CIDR/netmask entry (collapsing `/255.255.255.255` and dotted IPv4 masks).
    pub fn normalize_ip_or_cidr(ip_str: &str) -> Result<String, AppError> {
        let trimmed = ip_str.trim();
        if trimmed.is_empty() {
            return Err(AppError::validation(
                "IP or CIDR specification cannot be empty",
            ));
        }

        // Collapse identical `ip-ip` range representations emitted by Win32 COM (e.g. `fe80::1-fe80::1`)
        if !trimmed.contains('/') {
            if let Some((start_raw, end_raw)) = trimmed.split_once('-') {
                if let (Ok(start_ip), Ok(end_ip)) = (
                    start_raw.trim().parse::<std::net::IpAddr>(),
                    end_raw.trim().parse::<std::net::IpAddr>(),
                ) {
                    if start_ip == end_ip {
                        return Ok(start_ip.to_string());
                    }
                }
            }
        }

        if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
            let addr_clean = addr_part.trim();
            let mask_clean = prefix_part.trim();
            let ip: std::net::IpAddr = addr_clean.parse().map_err(|e| {
                AppError::validation(format!("Invalid IP address '{addr_clean}' in CIDR: {e}"))
            })?;

            // Support Windows Firewall COM dotted IPv4 netmasks such as `255.255.255.255` or `255.255.255.0`
            if let (std::net::IpAddr::V4(v4), Ok(mask_v4)) =
                (ip, mask_clean.parse::<std::net::Ipv4Addr>())
            {
                let bits = u32::from(mask_v4);
                let ones = bits.leading_ones();
                if ones + bits.trailing_zeros() != 32 {
                    return Err(AppError::validation(format!(
                        "Non-contiguous IPv4 subnet mask '{mask_clean}'"
                    )));
                }
                return Ok(if ones == 32 {
                    v4.to_string()
                } else {
                    format!("{v4}/{ones}")
                });
            }

            let prefix: u8 = mask_clean.parse().map_err(|e| {
                AppError::validation(format!("Invalid CIDR prefix '{mask_clean}': {e}"))
            })?;
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max_prefix {
                return Err(AppError::validation(format!(
                    "CIDR prefix /{prefix} exceeds maximum length of {max_prefix} for {}",
                    if ip.is_ipv4() { "IPv4" } else { "IPv6" }
                )));
            }
            if ip.is_ipv4() && prefix == 32 {
                return Ok(ip.to_string());
            }
            Ok(format!("{ip}/{prefix}"))
        } else {
            let ip: std::net::IpAddr = trimmed.parse().map_err(|e| {
                AppError::validation(format!("Invalid IP address '{trimmed}': {e}"))
            })?;
            Ok(ip.to_string())
        }
    }

    fn normalize_remote_ips(ips: &[String]) -> Result<Vec<String>, AppError> {
        ips.iter()
            .map(|ip| Self::normalize_ip_or_cidr(ip))
            .collect()
    }

    fn validate_ip_or_cidr(ip_str: &str) -> Result<(), AppError> {
        Self::normalize_ip_or_cidr(ip_str).map(|_| ())
    }
}

fn current_epoch_s() -> u64 {
    crate::current_epoch_s()
}

/// Returns `true` when `rule_id` strictly belongs to one of `route_ids` (`route-{id}` or `route-{id}-*`).
#[must_use]
pub fn is_rule_strictly_bound_to_routes(rule_id: &str, route_ids: &[String]) -> bool {
    route_ids.iter().any(|rid| {
        let trimmed = rid.trim();
        if trimmed.is_empty() {
            return false;
        }
        let exact = format!("route-{trimmed}");
        let prefix = format!("route-{trimmed}-");
        rule_id == exact || rule_id.starts_with(&prefix)
    })
}

#[cfg(test)]
mod tests {
    use super::is_rule_strictly_bound_to_routes;

    #[test]
    fn route_bound_rule_matcher_is_exact_and_ignores_blank_route_ids() {
        let route_ids = vec!["".to_string(), "  ".to_string(), "r1".to_string()];
        assert!(is_rule_strictly_bound_to_routes("route-r1", &route_ids));
        assert!(is_rule_strictly_bound_to_routes("route-r1-tcp", &route_ids));
        assert!(!is_rule_strictly_bound_to_routes("route-r10", &route_ids));
        assert!(!is_rule_strictly_bound_to_routes(
            "gateway-port-443",
            &route_ids
        ));
    }
}
