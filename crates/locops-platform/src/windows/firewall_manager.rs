//! Windows Firewall privileged management engine executing scoped rules via Win32 COM `INetFwPolicy2`.

use locops_core::application::firewall_service::FirewallService;
use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};
use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::{
    FirewallOperationKind, FirewallRule, FirewallTransitionRecord, ScopedFirewallRule,
};
use locops_core::domain::helper::{
    FirewallAction, FirewallProfile, HelperError, HelperErrorCode, RuleDirection, TransportProtocol,
};
use locops_core::ports::FirewallManagerPort;
use serde::{Deserialize, Serialize};
use windows::core::{Interface, BSTR, HRESULT};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_BOOL,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION,
    NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP,
    NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
    NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;

use crate::firewall_parsers::format_locops_rule_name;
pub use crate::firewall_parsers::LOCOPS_RULE_PREFIX;

const VARIANT_TRUE: VARIANT_BOOL = VARIANT_BOOL(-1);
const MANAGED_DESC_SUFFIX: &str = "Managed by LocOps";
const E_ACCESSDENIED_HRESULT: i32 = 0x8007_0005u32 as i32;

/// Checks if a Windows COM/Win32 error corresponds to `E_ACCESSDENIED` (`0x80070005`).
#[must_use]
pub fn is_access_denied_hresult(code: i32) -> bool {
    code == E_ACCESSDENIED_HRESULT
}

fn map_com_error(err: &windows::core::Error, context: &str) -> HelperError {
    if is_access_denied_hresult(err.code().0) {
        HelperError::new(
            HelperErrorCode::UnauthorizedCaller,
            format!("{context}: access denied ({err})"),
        )
    } else {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            format!("{context}: {err}"),
        )
    }
}

/// Replaces characters forbidden in serialized Windows Firewall COM fields (notably `|`).
fn sanitize_fw_text(input: &str) -> String {
    input.replace('|', "-").trim().to_string()
}

/// Formats the Windows Firewall rule Description while preserving a user display name cleanly.
///
/// Uses `" - "` instead of `" | "` because `FirewallAPI.dll` reserves `|` (`0x7C`) as its
/// internal rule-serialization delimiter and rejects descriptions containing `|` with `E_INVALIDARG`.
#[must_use]
pub fn format_rule_description(display_name: &str, rule_name: &str) -> String {
    format_rule_description_with_scope(display_name, rule_name, &[])
}

/// Formats the Windows Firewall rule Description and optionally embeds a preserved IP allowlist
/// (`[scope:...]`) when an IP-restricted rule is temporarily switched to full-port `Block`.
#[must_use]
pub fn format_rule_description_with_scope(
    display_name: &str,
    rule_name: &str,
    saved_scope: &[String],
) -> String {
    let clean = sanitize_fw_text(display_name);
    let clean_rule = sanitize_fw_text(rule_name);
    let scope_items: Vec<String> = saved_scope
        .iter()
        .map(|s| {
            let trimmed = s.trim();
            FirewallService::<InMemoryFirewallManager, InMemoryFirewallDiscovery>::normalize_ip_or_cidr(trimmed)
                .unwrap_or_else(|_| trimmed.to_string())
        })
        .map(|s| s.replace(['|', '[', ']'], "").trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let scope_tag = if scope_items.is_empty() {
        String::new()
    } else {
        format!("[scope:{}]", scope_items.join(","))
    };

    let has_label = !clean.is_empty() && clean != clean_rule && clean != MANAGED_DESC_SUFFIX;
    match (has_label, scope_tag.is_empty()) {
        (true, true) => format!("{clean} - {MANAGED_DESC_SUFFIX}"),
        (true, false) => format!("{clean} {scope_tag} - {MANAGED_DESC_SUFFIX}"),
        (false, true) => MANAGED_DESC_SUFFIX.to_string(),
        (false, false) => format!("{scope_tag} - {MANAGED_DESC_SUFFIX}"),
    }
}

/// Extracts the user display name and any preserved IP allowlist (`[scope:...]`)
/// from a LocOps-managed Windows Firewall rule description.
#[must_use]
pub fn parse_rule_description_and_scope(description: &str) -> (Option<String>, Vec<String>) {
    let trimmed = description.trim();
    for sep in [" - ", " — ", "|"] {
        if let Some((prefix, suffix)) = trimmed.rsplit_once(sep) {
            if suffix.trim() == MANAGED_DESC_SUFFIX {
                let raw_prefix = prefix.trim();
                let mut label_part = raw_prefix;
                let mut scope = Vec::new();
                if raw_prefix.ends_with(']') {
                    if let Some(start) = raw_prefix.rfind("[scope:") {
                        let inner = &raw_prefix[start + "[scope:".len()..raw_prefix.len() - 1];
                        scope = inner
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| {
                                FirewallService::<
                                    InMemoryFirewallManager,
                                    InMemoryFirewallDiscovery,
                                >::normalize_ip_or_cidr(s)
                                .unwrap_or_else(|_| s.to_string())
                            })
                            .collect();
                        label_part = raw_prefix[..start].trim();
                    }
                }
                let label = (!label_part.is_empty()).then(|| label_part.to_string());
                return (label, scope);
            }
        }
    }
    (None, Vec::new())
}

/// Extracts the user display name from a LocOps-managed Windows Firewall rule description.
#[must_use]
pub fn parse_rule_description(description: &str) -> Option<String> {
    parse_rule_description_and_scope(description).0
}

/// Computes the Windows Firewall COM `RemoteAddresses` string for a rule.
///
/// Full-port `Block` rules always match all remote addresses (`"*"`) so disabling an
/// IP-restricted `Allow` rule closes the entire port instead of blocking only that IP.
#[must_use]
pub fn effective_com_remote_addresses(action: FirewallAction, remote_ips: &[String]) -> String {
    if action == FirewallAction::Block {
        "*".to_string()
    } else {
        format_remote_addresses(remote_ips)
    }
}

/// RAII guard for COM apartment initialization on the calling thread.
pub(crate) struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    pub(crate) fn init() -> Result<Self, HelperError> {
        // SAFETY: `CoInitializeEx` is safe to invoke on any thread with `COINIT_MULTITHREADED`
        // and null reserved pointer; we track whether this call incremented the COM init count.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("COM initialization failed: 0x{:08x}", hr.0 as u32),
            ))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with a successful `CoInitializeEx` call on this same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Converts a `TransportProtocol` to the Win32 `NET_FW_IP_PROTOCOL_*` integer constant.
#[must_use]
pub fn protocol_to_com(proto: TransportProtocol) -> i32 {
    match proto {
        TransportProtocol::Tcp => NET_FW_IP_PROTOCOL_TCP.0,
        TransportProtocol::Udp => NET_FW_IP_PROTOCOL_UDP.0,
    }
}

/// Converts a Win32 `NET_FW_IP_PROTOCOL_*` integer constant to `TransportProtocol`.
#[must_use]
pub fn com_to_protocol(val: i32) -> Option<TransportProtocol> {
    if val == NET_FW_IP_PROTOCOL_TCP.0 {
        Some(TransportProtocol::Tcp)
    } else if val == NET_FW_IP_PROTOCOL_UDP.0 {
        Some(TransportProtocol::Udp)
    } else {
        None
    }
}

/// Converts an optional `FirewallProfile` to a Win32 `NET_FW_PROFILE2_*` bitmask.
#[must_use]
pub fn profile_to_com_mask(profile: Option<FirewallProfile>) -> i32 {
    profiles_to_com_mask(&[], profile)
}

/// Converts a slice of `FirewallProfile` flags (with legacy optional fallback) into a Win32 `NET_FW_PROFILE2_*` bitmask.
#[must_use]
pub fn profiles_to_com_mask(profiles: &[FirewallProfile], legacy: Option<FirewallProfile>) -> i32 {
    let mask = FirewallProfile::to_bitmask(profiles, legacy);
    if mask == (NET_FW_PROFILE2_DOMAIN.0 | NET_FW_PROFILE2_PRIVATE.0 | NET_FW_PROFILE2_PUBLIC.0) {
        NET_FW_PROFILE2_ALL.0
    } else {
        mask
    }
}

/// Decodes a Win32 `NET_FW_PROFILE2_*` bitmask into its constituent concrete `FirewallProfile` values.
#[must_use]
pub fn com_mask_to_profiles(mask: i32) -> Vec<FirewallProfile> {
    if mask == NET_FW_PROFILE2_ALL.0
        || mask == (NET_FW_PROFILE2_DOMAIN.0 | NET_FW_PROFILE2_PRIVATE.0 | NET_FW_PROFILE2_PUBLIC.0)
    {
        return vec![
            FirewallProfile::Domain,
            FirewallProfile::Private,
            FirewallProfile::Public,
        ];
    }
    let mut out = Vec::new();
    if (mask & NET_FW_PROFILE2_DOMAIN.0) != 0 {
        out.push(FirewallProfile::Domain);
    }
    if (mask & NET_FW_PROFILE2_PRIVATE.0) != 0 {
        out.push(FirewallProfile::Private);
    }
    if (mask & NET_FW_PROFILE2_PUBLIC.0) != 0 {
        out.push(FirewallProfile::Public);
    }
    out
}

/// Converts a Win32 `NET_FW_PROFILE2_*` bitmask to an optional single `FirewallProfile`.
#[must_use]
pub fn com_mask_to_profile(mask: i32) -> Option<FirewallProfile> {
    let profiles = com_mask_to_profiles(mask);
    match profiles.as_slice() {
        [single] => Some(*single),
        [FirewallProfile::Domain, FirewallProfile::Private, FirewallProfile::Public] => {
            Some(FirewallProfile::Any)
        }
        _ => None,
    }
}

/// Formats remote IP/CIDR entries into the COM `RemoteAddresses` string (`"*"` when unrestricted).
#[must_use]
pub fn format_remote_addresses(remote_ips: &[String]) -> String {
    if remote_ips.is_empty() {
        "*".to_string()
    } else {
        remote_ips.join(",")
    }
}

/// Parses a COM `RemoteAddresses` string back into normalized IP/CIDR entries,
/// stripping Windows Firewall's dotted netmask suffixes (`1.2.3.4/255.255.255.255` -> `1.2.3.4`).
#[must_use]
pub fn parse_remote_addresses(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty() && *item != "*")
        .map(|item| {
            locops_core::application::firewall_service::FirewallService::<
                locops_core::application::InMemoryFirewallManager,
                locops_core::application::InMemoryFirewallDiscovery,
            >::normalize_ip_or_cidr(item)
            .unwrap_or_else(|_| item.to_string())
        })
        .collect()
}

fn open_fw_policy_and_rules() -> Result<(ComGuard, INetFwPolicy2, INetFwRules), HelperError> {
    let guard = ComGuard::init()?;
    // SAFETY: COM is initialized via `ComGuard`; `NetFwPolicy2` is a standard in-proc Windows Firewall COM class.
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| map_com_error(&e, "Failed to create INetFwPolicy2 COM instance"))?;
    // SAFETY: `policy` is a valid `INetFwPolicy2` interface pointer.
    let rules = unsafe { policy.Rules() }
        .map_err(|e| map_com_error(&e, "Failed to access INetFwPolicy2::Rules"))?;
    Ok((guard, policy, rules))
}

fn open_fw_rules() -> Result<(ComGuard, INetFwRules), HelperError> {
    let (guard, _policy, rules) = open_fw_policy_and_rules()?;
    Ok((guard, rules))
}

/// Queries the currently active Windows Defender Firewall profile bitmask (`NET_FW_PROFILE2_*`).
#[must_use]
pub fn query_active_windows_profile_mask() -> Option<i32> {
    let (_guard, policy, _rules) = open_fw_policy_and_rules().ok()?;
    // SAFETY: `policy` is a valid `INetFwPolicy2` interface pointer initialized via COM.
    unsafe { policy.CurrentProfileTypes() }.ok()
}

fn read_firewall_rule(rule: &INetFwRule) -> Result<FirewallRule, HelperError> {
    // SAFETY: `rule` is a valid COM `INetFwRule` reference obtained from `INetFwRules`.
    unsafe {
        let name = rule.Name().map(|s| s.to_string()).unwrap_or_default();
        let enabled = rule.Enabled().map(|b| b.as_bool()).unwrap_or(false);
        let direction = match rule.Direction() {
            Ok(d) if d == NET_FW_RULE_DIR_OUT => RuleDirection::Outbound,
            _ => RuleDirection::Inbound,
        };
        let action = match rule.Action() {
            Ok(a) if a == NET_FW_ACTION_BLOCK => FirewallAction::Block,
            _ => FirewallAction::Allow,
        };
        let raw_profile_mask = rule.Profiles().ok();
        let profiles = raw_profile_mask
            .map(com_mask_to_profiles)
            .unwrap_or_default();
        let profile = raw_profile_mask.and_then(com_mask_to_profile);
        let protocol = rule.Protocol().ok().and_then(com_to_protocol);
        let local_ports = rule
            .LocalPorts()
            .ok()
            .map(|b| b.to_string())
            .filter(|s| !s.trim().is_empty());
        let application_name = rule
            .ApplicationName()
            .ok()
            .map(|b| b.to_string().trim().to_string())
            .filter(|s| !s.is_empty());
        let service_name = rule
            .ServiceName()
            .ok()
            .map(|b| b.to_string().trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(FirewallRule {
            name,
            enabled,
            direction,
            action,
            profile,
            profiles,
            protocol,
            local_ports,
            application_name,
            service_name,
        })
    }
}

fn read_scoped_rule(rule_id: &str, rule: &INetFwRule) -> Option<ScopedFirewallRule> {
    let parsed = read_firewall_rule(rule).ok()?;
    let port = parsed
        .local_ports
        .as_deref()
        .and_then(|s| s.trim().parse::<u16>().ok())?;
    let protocol = parsed.protocol.unwrap_or(TransportProtocol::Tcp);
    // SAFETY: `rule` is a valid COM `INetFwRule` reference.
    let mut remote_ips = unsafe { rule.RemoteAddresses() }
        .ok()
        .map(|b| parse_remote_addresses(&b.to_string()))
        .unwrap_or_default();
    // SAFETY: `rule` is a valid COM `INetFwRule` reference.
    let (parsed_name, saved_scope) = unsafe { rule.Description() }
        .ok()
        .map(|b| parse_rule_description_and_scope(&b.to_string()))
        .unwrap_or((None, Vec::new()));
    let display_name = parsed_name.unwrap_or_else(|| parsed.name.clone());
    if parsed.action == FirewallAction::Block && remote_ips.is_empty() && !saved_scope.is_empty() {
        remote_ips = saved_scope;
    }

    Some(ScopedFirewallRule {
        rule_id: rule_id.to_string(),
        display_name,
        direction: parsed.direction,
        action: parsed.action,
        protocol,
        port,
        profile: parsed.profile,
        profiles: parsed.profiles,
        remote_ips,
        enabled: parsed.enabled,
    })
}

/// Enumerates all Windows Defender Firewall rules via COM `INetFwPolicy2::Rules`.
pub(crate) fn enum_fw_rules() -> Result<Vec<FirewallRule>, AppError> {
    let (_guard, rules_col) = open_fw_rules().map_err(|e| AppError::platform(e.message))?;
    // SAFETY: `rules_col` is a valid `INetFwRules` collection; `_NewEnum` yields an `IEnumVARIANT`-capable unknown.
    let enumerator: IEnumVARIANT = unsafe { rules_col._NewEnum() }
        .and_then(|unk| unk.cast::<IEnumVARIANT>())
        .map_err(|e| {
            AppError::platform(format!("Failed to obtain firewall rule enumerator: {e}"))
        })?;

    let mut collected = Vec::new();
    let mut batch = [VARIANT::default()];

    loop {
        let mut fetched: u32 = 0;
        // SAFETY: `batch` has length 1 and `fetched` is initialized; `IEnumVARIANT::Next` writes 0 or 1 variant.
        let hr = unsafe { enumerator.Next(&mut batch, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }

        if let Ok(dispatch) = IDispatch::try_from(&batch[0]) {
            if let Ok(fw_rule) = dispatch.cast::<INetFwRule>() {
                if let Ok(parsed) = read_firewall_rule(&fw_rule) {
                    collected.push(parsed);
                }
            }
        }
        batch[0] = VARIANT::default();
    }

    Ok(collected)
}

fn format_rule_details_summary(rule: &ScopedFirewallRule) -> String {
    format!(
        "Name={} Dir={:?} Action={:?} Protocol={:?} Port={} Enabled={}",
        rule.display_name, rule.direction, rule.action, rule.protocol, rule.port, rule.enabled
    )
}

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
