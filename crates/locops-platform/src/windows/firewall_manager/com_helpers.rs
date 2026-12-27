use locops_core::application::firewall_service::FirewallService;
use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};
use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::{FirewallRule, ScopedFirewallRule};
use locops_core::domain::helper::{
    FirewallAction, FirewallProfile, HelperError, HelperErrorCode, RuleDirection, TransportProtocol,
};
use windows::core::Interface;
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_BOOL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN,
    NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;

pub(super) const VARIANT_TRUE: VARIANT_BOOL = VARIANT_BOOL(-1);
const MANAGED_DESC_SUFFIX: &str = "Managed by LocOps";
const E_ACCESSDENIED_HRESULT: i32 = 0x8007_0005u32 as i32;

/// Checks if a Windows COM/Win32 error corresponds to `E_ACCESSDENIED` (`0x80070005`).
#[must_use]
pub fn is_access_denied_hresult(code: i32) -> bool {
    code == E_ACCESSDENIED_HRESULT
}

pub(super) fn map_com_error(err: &windows::core::Error, context: &str) -> HelperError {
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
pub(super) fn sanitize_fw_text(input: &str) -> String {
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

pub(super) fn open_fw_rules() -> Result<(ComGuard, INetFwRules), HelperError> {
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

pub(super) fn read_scoped_rule(rule_id: &str, rule: &INetFwRule) -> Option<ScopedFirewallRule> {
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

pub(super) fn format_rule_details_summary(rule: &ScopedFirewallRule) -> String {
    format!(
        "Name={} Dir={:?} Action={:?} Protocol={:?} Port={} Enabled={}",
        rule.display_name, rule.direction, rule.action, rule.protocol, rule.port, rule.enabled
    )
}
