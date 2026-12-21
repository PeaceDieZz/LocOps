//! Cross-platform firewall parsing and port-matching helpers.

use locops_core::domain::firewall::{FirewallRule, ScopedFirewallRule};
use locops_core::domain::helper::{FirewallAction, RuleDirection, TransportProtocol};

/// Standard comment/display prefix assigned to all LocOps-managed firewall rules.
pub const LOCOPS_RULE_PREFIX: &str = "LocOps: ";

/// Formats the fully qualified rule comment/name with the LocOps prefix.
#[must_use]
pub fn format_locops_rule_name(rule_id: &str) -> String {
    format!("{LOCOPS_RULE_PREFIX}{rule_id}")
}

/// Formats an `iptables --comment` label preserving any deferred IP allowlist (`[scope:...]`)
/// while an IP-restricted rule is temporarily in full-port `Block` mode (bounded to 255 bytes).
#[must_use]
pub fn format_locops_rule_comment(rule_id: &str, saved_scope: &[String]) -> String {
    let base = format_locops_rule_name(rule_id);
    if saved_scope.is_empty() {
        return base;
    }
    let clean_ips: Vec<String> = saved_scope
        .iter()
        .map(|s| s.trim().replace(['[', ']'], ""))
        .filter(|s| !s.is_empty())
        .collect();
    if clean_ips.is_empty() {
        return base;
    }
    let candidate = format!("{base} [scope:{}]", clean_ips.join(","));
    if candidate.len() <= 255 {
        candidate
    } else {
        base
    }
}

/// Parses a LocOps `iptables --comment` label into `(rule_id, saved_scope)`.
#[must_use]
pub fn parse_locops_rule_comment(comment: &str) -> Option<(String, Vec<String>)> {
    let trimmed = comment.trim();
    let rest = trimmed.strip_prefix(LOCOPS_RULE_PREFIX)?.trim();
    if rest.ends_with(']') {
        if let Some(start) = rest.rfind(" [scope:") {
            let id = rest[..start].trim();
            let inner = &rest[start + " [scope:".len()..rest.len() - 1];
            let scope = inner
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            return (!id.is_empty()).then(|| (id.to_string(), scope));
        }
    }
    (!rest.is_empty()).then(|| (rest.to_string(), Vec::new()))
}

/// Splits an `iptables -S` output line into individual arguments while preserving
/// double/single quoted strings and backslash escapes.
#[must_use]
pub fn split_iptables_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            in_token = true;
            continue;
        }

        match quote {
            Some('"') => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                } else {
                    current.push(ch);
                }
                in_token = true;
            }
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
                in_token = true;
            }
            None => {
                if ch == '\\' {
                    escaped = true;
                    in_token = true;
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch.is_whitespace() {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else {
                    current.push(ch);
                    in_token = true;
                }
            }
        }
    }

    if in_token {
        args.push(current);
    }

    args
}

/// Extracts the exact value following `--comment` from tokenized `iptables -S` arguments.
#[must_use]
pub fn extract_iptables_comment(tokens: &[String]) -> Option<String> {
    tokens
        .windows(2)
        .find_map(|pair| (pair[0] == "--comment").then(|| pair[1].clone()))
}

/// Returns true only if the tokenized rule line carries an exact `--comment`
/// matching `LocOps: <rule_id>`.
#[must_use]
pub fn iptables_line_matches_rule_id(line: &str, rule_id: &str) -> bool {
    let tokens = split_iptables_args(line);
    extract_iptables_comment(&tokens)
        .and_then(|comment| parse_locops_rule_comment(&comment))
        .is_some_and(|(parsed_id, _)| parsed_id == rule_id)
}

fn find_flag_value<'a>(tokens: &'a [String], flags: &[&str]) -> Option<&'a str> {
    tokens.windows(2).find_map(|pair| {
        flags
            .iter()
            .any(|flag| pair[0] == *flag)
            .then_some(pair[1].as_str())
    })
}

fn parse_transport_protocol(value: &str) -> Option<TransportProtocol> {
    if value.eq_ignore_ascii_case("tcp") || value == "6" {
        Some(TransportProtocol::Tcp)
    } else if value.eq_ignore_ascii_case("udp") || value == "17" {
        Some(TransportProtocol::Udp)
    } else {
        None
    }
}

/// Parses a single `iptables -S` `-A ...` rule line into a `FirewallRule`.
#[must_use]
pub fn parse_iptables_rule_line(line: &str) -> Option<FirewallRule> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("-P")
        || trimmed.starts_with("-N")
    {
        return None;
    }

    let tokens = split_iptables_args(trimmed);
    if tokens.first().map(String::as_str) != Some("-A") || tokens.len() < 2 {
        return None;
    }

    let chain = &tokens[1];
    let direction = if chain == "OUTPUT" {
        RuleDirection::Outbound
    } else {
        RuleDirection::Inbound
    };

    let action = match find_flag_value(&tokens, &["-j"]) {
        Some(target)
            if target.eq_ignore_ascii_case("DROP") || target.eq_ignore_ascii_case("REJECT") =>
        {
            FirewallAction::Block
        }
        _ => FirewallAction::Allow,
    };

    let protocol = find_flag_value(&tokens, &["-p"]).and_then(parse_transport_protocol);
    let local_ports = find_flag_value(&tokens, &["--dport", "--dports"]).map(ToString::to_string);

    let name = extract_iptables_comment(&tokens).unwrap_or_else(|| {
        let clean_flags = tokens[2..].join(" ");
        if clean_flags.is_empty() {
            format!("{chain} rule")
        } else {
            format!("{chain} {clean_flags}")
        }
    });

    Some(FirewallRule {
        name,
        enabled: true,
        direction,
        action,
        profile: None,
        profiles: Vec::new(),
        protocol,
        local_ports,
        application_name: None,
        service_name: None,
    })
}

/// Parses the output of `iptables -S` into strongly-typed `FirewallRule` models.
#[must_use]
pub fn parse_iptables_output(output: &str) -> Vec<FirewallRule> {
    output
        .lines()
        .filter_map(parse_iptables_rule_line)
        .collect()
}

/// Parses an `iptables -S` line for an exact LocOps rule ID into a `ScopedFirewallRule`.
#[must_use]
pub fn parse_iptables_scoped_rule(rule_id: &str, line: &str) -> Option<ScopedFirewallRule> {
    if !iptables_line_matches_rule_id(line, rule_id) {
        return None;
    }

    let tokens = split_iptables_args(line.trim());
    if tokens.first().map(String::as_str) != Some("-A") || tokens.len() < 2 {
        return None;
    }

    let direction = if tokens[1] == "OUTPUT" {
        RuleDirection::Outbound
    } else {
        RuleDirection::Inbound
    };

    let protocol = find_flag_value(&tokens, &["-p"]).and_then(parse_transport_protocol)?;
    let port = find_flag_value(&tokens, &["--dport"])?
        .parse::<u16>()
        .ok()?;

    let action = match find_flag_value(&tokens, &["-j"]) {
        Some(target)
            if target.eq_ignore_ascii_case("DROP") || target.eq_ignore_ascii_case("REJECT") =>
        {
            FirewallAction::Block
        }
        _ => FirewallAction::Allow,
    };

    let mut remote_ips: Vec<String> = find_flag_value(&tokens, &["-s"])
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    if action == FirewallAction::Block && remote_ips.is_empty() {
        if let Some((_, saved_scope)) =
            extract_iptables_comment(&tokens).and_then(|c| parse_locops_rule_comment(&c))
        {
            remote_ips = saved_scope;
        }
    }

    Some(ScopedFirewallRule {
        rule_id: rule_id.to_string(),
        display_name: format_locops_rule_name(rule_id),
        direction,
        action,
        protocol,
        port,
        profile: None,
        profiles: Vec::new(),
        remote_ips,
        enabled: true,
    })
}

/// Converts a `-A <CHAIN> ...` line from `iptables -S` into `iptables -D <CHAIN> ...` args
/// while keeping quoted arguments (such as `--comment "LocOps: foo"`) as single argv entries.
#[must_use]
pub fn build_iptables_delete_args(line: &str) -> Option<Vec<String>> {
    let mut tokens = split_iptables_args(line.trim());
    if tokens.first().map(String::as_str) != Some("-A") || tokens.len() < 2 {
        return None;
    }
    tokens[0] = "-D".to_string();
    Some(tokens)
}

/// Converts a `-A <CHAIN> ...` line from `iptables -S` into `iptables -I <CHAIN> ...` args
/// while keeping quoted arguments intact.
#[must_use]
pub fn build_iptables_restore_args(line: &str) -> Option<Vec<String>> {
    let mut tokens = split_iptables_args(line.trim());
    if tokens.first().map(String::as_str) != Some("-A") || tokens.len() < 2 {
        return None;
    }
    tokens[0] = "-I".to_string();
    Some(tokens)
}

/// Evaluates whether a firewall port specification (`*`, `80`, `80,443`, `8000-8010`, `8000:8010`)
/// covers the requested port.
#[must_use]
pub fn port_spec_matches(spec: &str, port: u16) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return true;
    }

    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_raw, end_raw)) = token.split_once('-').or_else(|| token.split_once(':'))
        {
            if let (Ok(start), Ok(end)) = (
                start_raw.trim().parse::<u16>(),
                end_raw.trim().parse::<u16>(),
            ) {
                if start <= end && port >= start && port <= end {
                    return true;
                }
            }
            continue;
        }
        if let Ok(single) = token.parse::<u16>() {
            if single == port {
                return true;
            }
        }
    }

    false
}
