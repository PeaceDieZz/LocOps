use crate::domain::app_error::AppError;
use crate::domain::firewall::{FirewallRule, FirewallTransitionRecord, ScopedFirewallRule};

/// Port for firewall rule discovery.
pub trait FirewallDiscoveryPort: Send + Sync {
    /// Lists all active firewall rules.
    fn list_rules(&self) -> Result<Vec<FirewallRule>, AppError>;
}

/// Port defining mutating operational actions on scoped firewall rules.
pub trait FirewallManagerPort: Send + Sync {
    /// Applies a scoped firewall rule with verified read-back and rollback on error.
    fn apply_scoped_rule(
        &self,
        rule: &ScopedFirewallRule,
    ) -> Result<FirewallTransitionRecord, AppError>;

    /// Applies multiple scoped firewall rules inside a single elevated batch when supported.
    fn apply_scoped_rules_batch(
        &self,
        rules: &[ScopedFirewallRule],
    ) -> Result<Vec<FirewallTransitionRecord>, AppError> {
        let mut outcomes = Vec::with_capacity(rules.len());
        for rule in rules {
            outcomes.push(self.apply_scoped_rule(rule)?);
        }
        Ok(outcomes)
    }

    /// Removes a LocOps-managed firewall rule with verified read-back and rollback on error.
    fn remove_scoped_rule(&self, rule_id: &str) -> Result<FirewallTransitionRecord, AppError>;

    /// Queries the current state of a specific scoped firewall rule.
    fn query_scoped_rule(&self, rule_id: &str) -> Result<Option<ScopedFirewallRule>, AppError>;
}
