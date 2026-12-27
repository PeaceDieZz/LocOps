//! Windows Firewall privileged management engine executing scoped rules via Win32 COM `INetFwPolicy2`.

mod com_helpers;

pub(crate) use com_helpers::enum_fw_rules;
pub use com_helpers::{
    com_mask_to_profile, com_mask_to_profiles, com_to_protocol, effective_com_remote_addresses,
    format_remote_addresses, format_rule_description, format_rule_description_with_scope,
    is_access_denied_hresult, parse_remote_addresses, parse_rule_description,
    parse_rule_description_and_scope, profile_to_com_mask, profiles_to_com_mask, protocol_to_com,
    query_active_windows_profile_mask,
};
use com_helpers::{
    format_rule_details_summary, map_com_error, open_fw_rules, read_scoped_rule, sanitize_fw_text,
    VARIANT_TRUE,
};

use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::{
    FirewallOperationKind, FirewallTransitionRecord, ScopedFirewallRule,
};
use locops_core::domain::helper::{
    FirewallAction, FirewallProfile, HelperError, HelperErrorCode, RuleDirection, TransportProtocol,
};
use locops_core::ports::FirewallManagerPort;
use serde::{Deserialize, Serialize};
use windows::core::{BSTR, HRESULT};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, VARIANT_BOOL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwRule, NetFwRule, NET_FW_ACTION, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

use crate::firewall_parsers::format_locops_rule_name;
pub use crate::firewall_parsers::LOCOPS_RULE_PREFIX;

/// Firewall rule snapshot representing the captured state before or after mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSnapshot {
    pub rule_name: String,
    pub exists: bool,
    pub raw_details: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_rule: Option<ScopedFirewallRule>,
}

/// Detailed outcome of a privileged firewall operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallExecutionOutcome {
    pub rule_name: String,
    pub before_state: FirewallRuleSnapshot,
    pub after_state: FirewallRuleSnapshot,
    pub rollback_attempted: bool,
    pub rollback_succeeded: bool,
}

/// Native Windows Firewall manager executing scoped rule modifications via Win32 COM `INetFwPolicy2`.
#[derive(Debug, Clone, Default)]
pub struct WindowsFirewallManager;

impl WindowsFirewallManager {
    /// Creates a new Windows Firewall manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Formats the canonical Windows Firewall rule name (`LocOps: <rule_id>`).
    #[must_use]
    pub fn format_rule_name(rule_id: &str) -> String {
        format_locops_rule_name(rule_id)
    }

    /// Queries Windows Defender Firewall for a specific LocOps rule via `INetFwRules::Item`.
    pub fn query_rule(&self, rule_name: &str) -> Result<FirewallRuleSnapshot, HelperError> {
        let (_guard, rules) = open_fw_rules()?;
        let bstr_name = BSTR::from(rule_name);
        // SAFETY: `rules` and `bstr_name` are valid COM inputs for `INetFwRules::Item`.
        match unsafe { rules.Item(&bstr_name) } {
            Ok(fw_rule) => {
                let rule_id = rule_name
                    .strip_prefix(LOCOPS_RULE_PREFIX)
                    .unwrap_or(rule_name);
                let scoped_rule = read_scoped_rule(rule_id, &fw_rule);
                let raw_details = scoped_rule.as_ref().map(format_rule_details_summary);
                Ok(FirewallRuleSnapshot {
                    rule_name: rule_name.to_string(),
                    exists: true,
                    raw_details,
                    scoped_rule,
                })
            }
            Err(err) if err.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => {
                Ok(FirewallRuleSnapshot {
                    rule_name: rule_name.to_string(),
                    exists: false,
                    raw_details: None,
                    scoped_rule: None,
                })
            }
            Err(err) => Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to query firewall rule '{rule_name}': {err}"),
            )),
        }
    }

    fn create_com_rule(
        &self,
        rule_name: &str,
        rule: &ScopedFirewallRule,
    ) -> Result<(), HelperError> {
        let (_guard, rules) = open_fw_rules()?;
        // SAFETY: COM is initialized by `open_fw_rules`; `NetFwRule` is a standard Windows Firewall COM class.
        let fw_rule: INetFwRule =
            unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }.map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to instantiate INetFwRule: {e}"),
                )
            })?;

        let dir_com: NET_FW_RULE_DIRECTION = match rule.direction {
            RuleDirection::Inbound => NET_FW_RULE_DIR_IN,
            RuleDirection::Outbound => NET_FW_RULE_DIR_OUT,
        };
        let action_com: NET_FW_ACTION = match rule.action {
            FirewallAction::Allow => NET_FW_ACTION_ALLOW,
            FirewallAction::Block => NET_FW_ACTION_BLOCK,
        };
        let proto_com = protocol_to_com(rule.protocol);
        let profile_mask = profiles_to_com_mask(&rule.profiles, rule.profile);
        let remote_str = effective_com_remote_addresses(rule.action, &rule.remote_ips);
        let clean_rule_name = sanitize_fw_text(rule_name);
        let saved_scope: &[String] = if rule.action == FirewallAction::Block {
            &rule.remote_ips
        } else {
            &[]
        };
        let description =
            format_rule_description_with_scope(&rule.display_name, &clean_rule_name, saved_scope);
        let clean_remote = sanitize_fw_text(&remote_str);

        // SAFETY: `fw_rule` is a freshly created valid `INetFwRule` COM interface; setters take owned `BSTR`/scalars.
        // Note: `SetProtocol` must be invoked before `SetLocalPorts` per Windows Firewall COM contract.
        unsafe {
            fw_rule
                .SetName(&BSTR::from(clean_rule_name.as_str()))
                .map_err(|e| {
                    map_com_error(
                        &e,
                        &format!("Windows Firewall COM SetName failed for '{rule_name}'"),
                    )
                })?;
            fw_rule.SetGrouping(&BSTR::from("LocOps")).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM SetGrouping failed for '{rule_name}'"),
                )
            })?;
            fw_rule
                .SetDescription(&BSTR::from(description.as_str()))
                .map_err(|e| {
                    map_com_error(
                        &e,
                        &format!("Windows Firewall COM SetDescription failed for '{rule_name}'"),
                    )
                })?;
            fw_rule.SetDirection(dir_com).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM SetDirection failed for '{rule_name}'"),
                )
            })?;
            fw_rule.SetAction(action_com).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM SetAction failed for '{rule_name}'"),
                )
            })?;
            fw_rule.SetProtocol(proto_com).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM SetProtocol failed for '{rule_name}'"),
                )
            })?;
            fw_rule
                .SetLocalPorts(&BSTR::from(rule.port.to_string()))
                .map_err(|e| {
                    map_com_error(
                        &e,
                        &format!("Windows Firewall COM SetLocalPorts failed for '{rule_name}'"),
                    )
                })?;
            fw_rule
                .SetRemoteAddresses(&BSTR::from(clean_remote.as_str()))
                .map_err(|e| {
                    map_com_error(
                        &e,
                        &format!(
                            "Windows Firewall COM SetRemoteAddresses failed for '{rule_name}'"
                        ),
                    )
                })?;
            fw_rule.SetProfiles(profile_mask).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM SetProfiles failed for '{rule_name}'"),
                )
            })?;
            fw_rule
                .SetEnabled(if rule.enabled {
                    VARIANT_TRUE
                } else {
                    VARIANT_BOOL(0)
                })
                .map_err(|e| {
                    map_com_error(
                        &e,
                        &format!("Windows Firewall COM SetEnabled failed for '{rule_name}'"),
                    )
                })?;
            rules.Add(&fw_rule).map_err(|e| {
                map_com_error(
                    &e,
                    &format!("Windows Firewall COM Add failed for '{rule_name}'"),
                )
            })?;
        }
        Ok(())
    }

    fn delete_com_rule(&self, rule_name: &str) -> Result<(), HelperError> {
        if !rule_name.starts_with(LOCOPS_RULE_PREFIX) {
            return Err(HelperError::new(
                HelperErrorCode::DisallowedOperation,
                format!("Refusing to delete non-LocOps firewall rule '{rule_name}'"),
            ));
        }
        let (_guard, rules) = open_fw_rules()?;
        let name_bstr = BSTR::from(rule_name);
        for _ in 0..8 {
            // Verify Grouping is either empty or "LocOps" before removing.
            // SAFETY: `rules` and `name_bstr` are valid COM inputs for `INetFwRules::Item`.
            if let Ok(existing) = unsafe { rules.Item(&name_bstr) } {
                // SAFETY: `existing` is a valid `INetFwRule` interface pointer.
                if let Ok(grouping) = unsafe { existing.Grouping() } {
                    let g_str = grouping.to_string();
                    if !g_str.trim().is_empty() && g_str.trim() != "LocOps" {
                        return Err(HelperError::new(
                            HelperErrorCode::DisallowedOperation,
                            format!(
                                "Refusing to delete rule '{rule_name}' owned by external grouping '{g_str}'"
                            ),
                        ));
                    }
                }
            }

            // SAFETY: `rules` and `name_bstr` are valid COM inputs for `INetFwRules::Remove`.
            match unsafe { rules.Remove(&name_bstr) } {
                Ok(()) => {
                    // Check if Windows Firewall still contains another rule with the same name
                    // SAFETY: `rules.Item` safely queries by exact name.
                    if unsafe { rules.Item(&name_bstr) }.is_err() {
                        return Ok(());
                    }
                }
                Err(err) if err.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => {
                    return Ok(());
                }
                Err(err) => {
                    return Err(map_com_error(
                        &err,
                        &format!("Failed to delete firewall rule '{rule_name}'"),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn restore_baseline(&self, rule_name: &str, before: &FirewallRuleSnapshot) -> bool {
        if before.exists {
            let _ = self.delete_com_rule(rule_name);
            if let Some(ref scoped) = before.scoped_rule {
                if self.create_com_rule(rule_name, scoped).is_err() {
                    return false;
                }
            } else {
                return false;
            }
            self.query_rule(rule_name)
                .map(|s| s.exists)
                .unwrap_or(false)
        } else {
            let _ = self.delete_com_rule(rule_name);
            self.query_rule(rule_name)
                .map(|s| !s.exists)
                .unwrap_or(false)
        }
    }

    /// Applies a scoped firewall rule with read-back verification and automatic rollback on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rule(
        &self,
        rule_id: &str,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profile: Option<FirewallProfile>,
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        self.apply_rule_with_display_name(
            rule_id, None, direction, action, protocol, port, profile, remote_ips,
        )
    }

    /// Applies a scoped firewall rule while preserving an optional human-readable display name.
    /// Executes directly via Windows Firewall COM when the current process is already elevated,
    /// otherwise delegates cleanly to the co-located `locops-helper.exe` over UAC-elevated named pipe.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rule_with_display_name(
        &self,
        rule_id: &str,
        display_name: Option<&str>,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profile: Option<FirewallProfile>,
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        let normalized_profiles = FirewallProfile::normalize_list(&[], profile);
        self.apply_rule_with_profiles(
            rule_id,
            display_name,
            direction,
            action,
            protocol,
            port,
            &normalized_profiles,
            remote_ips,
        )
    }

    /// Applies a scoped firewall rule with explicit multi-profile targeting.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rule_with_profiles(
        &self,
        rule_id: &str,
        display_name: Option<&str>,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profiles: &[FirewallProfile],
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        let normalized_profiles = FirewallProfile::normalize_list(profiles, None);
        let legacy_profile = FirewallProfile::to_legacy_single(&normalized_profiles);
        if crate::windows::helper_adapter::is_current_process_elevated() {
            return self.com_apply_rule_with_profiles(
                rule_id,
                display_name,
                direction,
                action,
                protocol,
                port,
                &normalized_profiles,
                remote_ips,
            );
        }

        let rule_name = Self::format_rule_name(rule_id);
        let resolved_display = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rule_name)
            .to_string();

        let before_state = self.query_rule(&rule_name).unwrap_or(FirewallRuleSnapshot {
            rule_name: rule_name.clone(),
            exists: false,
            raw_details: None,
            scoped_rule: None,
        });

        crate::windows::session_broker::ElevatedSessionBroker::global().execute_elevated(
            locops_core::domain::helper::PrivilegedOperation::FirewallApply {
                rule_id: rule_id.to_string(),
                display_name: resolved_display,
                direction,
                action,
                protocol,
                port,
                profile: legacy_profile,
                profiles: normalized_profiles,
                remote_ips: remote_ips.to_vec(),
            },
        )?;

        let after_state = self.query_rule(&rule_name)?;
        Ok(FirewallExecutionOutcome {
            rule_name,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Directly executes a scoped firewall rule mutation via Windows Firewall COM inside the current process.
    #[allow(clippy::too_many_arguments)]
    pub fn com_apply_rule_with_display_name(
        &self,
        rule_id: &str,
        display_name: Option<&str>,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profile: Option<FirewallProfile>,
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        let normalized_profiles = FirewallProfile::normalize_list(&[], profile);
        self.com_apply_rule_with_profiles(
            rule_id,
            display_name,
            direction,
            action,
            protocol,
            port,
            &normalized_profiles,
            remote_ips,
        )
    }

    /// Directly executes a scoped firewall rule mutation with explicit multi-profile targeting via Windows Firewall COM.
    #[allow(clippy::too_many_arguments)]
    pub fn com_apply_rule_with_profiles(
        &self,
        rule_id: &str,
        display_name: Option<&str>,
        direction: RuleDirection,
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profiles: &[FirewallProfile],
        remote_ips: &[String],
    ) -> Result<FirewallExecutionOutcome, HelperError> {
        let rule_name = Self::format_rule_name(rule_id);
        let before_state = self.query_rule(&rule_name)?;

        if before_state.exists {
            if let Err(err) = self.delete_com_rule(&rule_name) {
                let rollback_ok = self.restore_baseline(&rule_name, &before_state);
                return Err(err.with_rollback(true, rollback_ok));
            }
        }

        let normalized_profiles = FirewallProfile::normalize_list(profiles, None);
        let target_rule = ScopedFirewallRule {
            rule_id: rule_id.to_string(),
            display_name: display_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rule_name)
                .to_string(),
            direction,
            action,
            protocol,
            port,
            profile: FirewallProfile::to_legacy_single(&normalized_profiles),
            profiles: normalized_profiles,
            remote_ips: remote_ips.to_vec(),
            enabled: true,
        };

        if let Err(err) = self.create_com_rule(&rule_name, &target_rule) {
            let rollback_ok = self.restore_baseline(&rule_name, &before_state);
            return Err(err.with_rollback(true, rollback_ok));
        }

        let after_state = self.query_rule(&rule_name)?;
        if !after_state.exists {
            let rollback_ok = self.restore_baseline(&rule_name, &before_state);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Firewall rule '{rule_name}' was not found after creation"),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(FirewallExecutionOutcome {
            rule_name,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Removes a LocOps-managed firewall rule (delegating to elevated `locops-helper.exe` if unprivileged).
    pub fn remove_rule(&self, rule_id: &str) -> Result<FirewallExecutionOutcome, HelperError> {
        if crate::windows::helper_adapter::is_current_process_elevated() {
            return self.com_remove_rule(rule_id);
        }

        let rule_name = Self::format_rule_name(rule_id);
        let before_state = self.query_rule(&rule_name).unwrap_or(FirewallRuleSnapshot {
            rule_name: rule_name.clone(),
            exists: false,
            raw_details: None,
            scoped_rule: None,
        });

        crate::windows::session_broker::ElevatedSessionBroker::global().execute_elevated(
            locops_core::domain::helper::PrivilegedOperation::FirewallRemove {
                rule_id: rule_id.to_string(),
            },
        )?;

        let after_state = self.query_rule(&rule_name)?;
        Ok(FirewallExecutionOutcome {
            rule_name,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Directly removes a LocOps-managed firewall rule via Windows Firewall COM inside the current process.
    pub fn com_remove_rule(&self, rule_id: &str) -> Result<FirewallExecutionOutcome, HelperError> {
        let rule_name = Self::format_rule_name(rule_id);
        let before_state = self.query_rule(&rule_name)?;

        if !before_state.exists {
            return Ok(FirewallExecutionOutcome {
                rule_name: rule_name.clone(),
                before_state,
                after_state: FirewallRuleSnapshot {
                    rule_name,
                    exists: false,
                    raw_details: None,
                    scoped_rule: None,
                },
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        if let Err(e) = self.delete_com_rule(&rule_name) {
            let rollback_ok = self.restore_baseline(&rule_name, &before_state);
            return Err(e.with_rollback(true, rollback_ok));
        }

        let after_state = self.query_rule(&rule_name)?;
        if after_state.exists {
            let rollback_ok = self.restore_baseline(&rule_name, &before_state);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to delete firewall rule '{rule_name}' (still present)"),
            )
            .with_rollback(true, rollback_ok));
        }

        Ok(FirewallExecutionOutcome {
            rule_name,
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }
}

impl FirewallManagerPort for WindowsFirewallManager {
    fn query_scoped_rule(&self, rule_id: &str) -> Result<Option<ScopedFirewallRule>, AppError> {
        let rule_name = Self::format_rule_name(rule_id);
        let snapshot = self
            .query_rule(&rule_name)
            .map_err(map_helper_error_to_app)?;
        Ok(snapshot.scoped_rule)
    }

    fn apply_scoped_rule(
        &self,
        rule: &ScopedFirewallRule,
    ) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let effective_profiles = rule.effective_profiles();
        let outcome = self
            .apply_rule_with_profiles(
                &rule.rule_id,
                Some(&rule.display_name),
                rule.direction,
                rule.action,
                rule.protocol,
                rule.port,
                &effective_profiles,
                &rule.remote_ips,
            )
            .map_err(map_helper_error_to_app)?;

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Apply,
            rule_id: rule.rule_id.clone(),
            before_rule: outcome.before_state.scoped_rule,
            target_rule: Some(rule.clone()),
            observed_rule: outcome.after_state.scoped_rule,
            success: true,
            rollback_attempted: outcome.rollback_attempted,
            rollback_succeeded: outcome.rollback_succeeded,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }

    fn apply_scoped_rules_batch(
        &self,
        rules: &[ScopedFirewallRule],
    ) -> Result<Vec<FirewallTransitionRecord>, AppError> {
        if rules.is_empty() {
            return Ok(Vec::new());
        }
        if crate::windows::helper_adapter::is_current_process_elevated() {
            let mut records = Vec::with_capacity(rules.len());
            for rule in rules {
                records.push(self.apply_scoped_rule(rule)?);
            }
            return Ok(records);
        }

        let specs: Vec<locops_core::domain::helper::FirewallApplyRuleSpec> = rules
            .iter()
            .map(|r| {
                let eff = r.effective_profiles();
                locops_core::domain::helper::FirewallApplyRuleSpec {
                    rule_id: r.rule_id.clone(),
                    display_name: r.display_name.clone(),
                    direction: r.direction,
                    action: r.action,
                    protocol: r.protocol,
                    port: r.port,
                    profile: FirewallProfile::to_legacy_single(&eff),
                    profiles: eff,
                    remote_ips: r.remote_ips.clone(),
                }
            })
            .collect();

        crate::windows::session_broker::ElevatedSessionBroker::global()
            .execute_elevated(
                locops_core::domain::helper::PrivilegedOperation::FirewallApplyBatch {
                    rules: specs,
                },
            )
            .map_err(map_helper_error_to_app)?;

        let now_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut records = Vec::with_capacity(rules.len());
        for rule in rules {
            let observed = self.query_scoped_rule(&rule.rule_id).ok().flatten();
            records.push(FirewallTransitionRecord {
                operation: FirewallOperationKind::Apply,
                rule_id: rule.rule_id.clone(),
                before_rule: None,
                target_rule: Some(rule.clone()),
                observed_rule: observed,
                success: true,
                rollback_attempted: false,
                rollback_succeeded: false,
                timestamp_epoch_s: now_epoch_s,
                error_message: None,
            });
        }
        Ok(records)
    }

    fn remove_scoped_rule(&self, rule_id: &str) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let outcome = self.remove_rule(rule_id).map_err(map_helper_error_to_app)?;

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Remove,
            rule_id: rule_id.to_string(),
            before_rule: outcome.before_state.scoped_rule,
            target_rule: None,
            observed_rule: outcome.after_state.scoped_rule,
            success: true,
            rollback_attempted: outcome.rollback_attempted,
            rollback_succeeded: outcome.rollback_succeeded,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }
}

fn map_helper_error_to_app(err: HelperError) -> AppError {
    if err.code == HelperErrorCode::UnauthorizedCaller {
        AppError::permission_denied(err.message)
    } else {
        AppError::platform(err.message)
    }
}
