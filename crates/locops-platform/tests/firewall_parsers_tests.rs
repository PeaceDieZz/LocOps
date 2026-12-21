use locops_core::domain::helper::{FirewallAction, RuleDirection, TransportProtocol};
use locops_platform::firewall_parsers::{
    build_iptables_delete_args, build_iptables_restore_args, format_locops_rule_comment,
    iptables_line_matches_rule_id, parse_iptables_output, parse_iptables_scoped_rule,
    parse_locops_rule_comment, port_spec_matches, split_iptables_args,
};

#[test]
fn test_split_iptables_args_preserves_quotes_and_escapes() {
    let line = r#"-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "LocOps: caddy-https" -j ACCEPT"#;
    let args = split_iptables_args(line);
    assert_eq!(
        args,
        vec![
            "-A",
            "INPUT",
            "-p",
            "tcp",
            "-m",
            "tcp",
            "--dport",
            "443",
            "-m",
            "comment",
            "--comment",
            "LocOps: caddy-https",
            "-j",
            "ACCEPT",
        ]
    );

    let escaped = r#"-A INPUT -m comment --comment "LocOps: \"quoted\"" -j ACCEPT"#;
    let escaped_args = split_iptables_args(escaped);
    assert_eq!(escaped_args[5], r#"LocOps: "quoted""#);
}

#[test]
fn test_iptables_line_matches_rule_id_is_exact_not_substring() {
    let http_line =
        r#"-A INPUT -p tcp -m tcp --dport 80 -m comment --comment "LocOps: caddy-http" -j ACCEPT"#;

    assert!(iptables_line_matches_rule_id(http_line, "caddy-http"));
    assert!(
        !iptables_line_matches_rule_id(http_line, "caddy"),
        "Must not match prefix/substring rule ID 'caddy' against 'LocOps: caddy-http'"
    );
    assert!(!iptables_line_matches_rule_id(http_line, "http"));
}

#[test]
fn test_build_iptables_delete_and_restore_args_keep_quoted_comment_single_arg() {
    let line = r#"-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -m comment --comment "LocOps: caddy-https" -j DROP"#;

    let del = build_iptables_delete_args(line).expect("delete args");
    assert_eq!(del[0], "-D");
    assert!(del.contains(&"LocOps: caddy-https".to_string()));
    assert!(!del.contains(&"\"LocOps:".to_string()));

    let restore = build_iptables_restore_args(line).expect("restore args");
    assert_eq!(restore[0], "-I");
    assert_eq!(restore[1..], del[1..]);

    assert!(build_iptables_delete_args("-P INPUT ACCEPT").is_none());
}

#[test]
fn test_parse_iptables_scoped_rule_and_output() {
    let line = r#"-A OUTPUT -s 192.168.1.10/32,10.0.0.0/8 -p udp --dport 5353 -m comment --comment "LocOps: mdns-out" -j DROP"#;

    let parsed = parse_iptables_scoped_rule("mdns-out", line).expect("scoped rule");
    assert_eq!(parsed.rule_id, "mdns-out");
    assert_eq!(parsed.direction, RuleDirection::Outbound);
    assert_eq!(parsed.protocol, TransportProtocol::Udp);
    assert_eq!(parsed.port, 5353);
    assert_eq!(parsed.action, FirewallAction::Block);
    assert_eq!(
        parsed.remote_ips,
        vec!["192.168.1.10/32".to_string(), "10.0.0.0/8".to_string()]
    );

    // Mismatched rule ID must yield None
    assert!(parse_iptables_scoped_rule("mdns", line).is_none());

    // Block rules omit -s and store preserved IP allowlist inside --comment [scope:...]
    let ips = vec!["192.168.1.50".to_string(), "10.0.0.0/24".to_string()];
    let comment = format_locops_rule_comment("port-8080-tcp", &ips);
    assert_eq!(
        parse_locops_rule_comment(&comment),
        Some(("port-8080-tcp".to_string(), ips.clone()))
    );
    #[cfg(target_os = "linux")]
    {
        let block_args =
            locops_platform::linux::firewall_manager::LinuxFirewallManager::build_add_rule_args(
                "port-8080-tcp",
                RuleDirection::Inbound,
                FirewallAction::Block,
                TransportProtocol::Tcp,
                8080,
                &ips,
            );
        assert!(!block_args.contains(&"-s".to_string()));
        assert!(block_args.contains(&"DROP".to_string()));
        assert!(block_args.contains(&comment));
    }

    let blocked_line =
        format!(r#"-A INPUT -p tcp --dport 8080 -m comment --comment "{comment}" -j DROP"#);
    assert!(iptables_line_matches_rule_id(
        &blocked_line,
        "port-8080-tcp"
    ));
    assert!(!iptables_line_matches_rule_id(&blocked_line, "port-8080"));
    let restored =
        parse_iptables_scoped_rule("port-8080-tcp", &blocked_line).expect("restored scope");
    assert_eq!(restored.action, FirewallAction::Block);
    assert_eq!(restored.remote_ips, ips);

    // Line without --dport must yield None rather than silently defaulting to port 80
    let no_port = r#"-A INPUT -p tcp -m comment --comment "LocOps: no-port" -j ACCEPT"#;
    assert!(parse_iptables_scoped_rule("no-port", no_port).is_none());

    let output = format!("{line}\n{no_port}\n");
    let rules = parse_iptables_output(&output);
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].local_ports.as_deref(), Some("5353"));
    assert_eq!(rules[0].protocol, Some(TransportProtocol::Udp));
    assert_eq!(rules[1].local_ports, None);
}

#[test]
fn test_port_spec_matches_ranges_lists_and_rejects_partial_digits() {
    assert!(port_spec_matches("*", 80));
    assert!(port_spec_matches("any", 443));
    assert!(port_spec_matches("80", 80));
    assert!(port_spec_matches("80, 443, 8443", 443));
    assert!(port_spec_matches("8000-8010", 8005));
    assert!(port_spec_matches("8000:8010", 8000));

    assert!(!port_spec_matches("8080", 80));
    assert!(!port_spec_matches("180,8080,8000-8010", 80));
    assert!(!port_spec_matches("8010-8000", 8005));
    assert!(!port_spec_matches("", 80));
}
