use super::*;
use crate::domain::dns::DomainRegistryEntry;
use crate::domain::models::{DomainName, HeaderDirection, HeaderRule, UpstreamTarget};

fn sample_meta() -> ConfigDiffMeta {
    ConfigDiffMeta {
        base_label: "base".to_string(),
        target_label: "target".to_string(),
        base_hash: "hash1".to_string(),
        target_hash: "hash2".to_string(),
        base_timestamp_epoch_s: Some(100),
        target_timestamp_epoch_s: Some(200),
    }
}

#[test]
fn test_identical_snapshots_produce_empty_diff() {
    let project = Project::new("Web", None, 100).unwrap();
    let route = Route::new(
        project.id,
        DomainName::parse("app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    let domain = DomainRegistryEntry::new(
        route.domain.clone(),
        None,
        Some(route.id),
        Some(project.id),
        None,
        100,
    );
    let (snap_a, _) = ManagedStateSnapshot::from_live_state(
        std::slice::from_ref(&project),
        std::slice::from_ref(&route),
        std::slice::from_ref(&domain),
        "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
    );
    let (snap_b, _) = ManagedStateSnapshot::from_live_state(
        &[project],
        &[route],
        &[domain],
        "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
    );

    let report = compute_config_diff(&snap_a, &snap_b, sample_meta(), 0);
    assert!(!report.has_changes);
    assert!(report.route_diffs.is_empty());
    assert!(report.project_diffs.is_empty());
    assert!(report.domain_diffs.is_empty());
    assert!(report.caddyfile_hunks.is_empty());
    assert!(report.unified_caddyfile_diff.is_empty());
    assert!(report.includes_projects_and_domains);
}

#[test]
fn test_route_project_domain_diff_and_header_redaction() {
    let p1 = Project::new("Core API", Some("/srv/api".into()), 100).unwrap();
    let p2 = Project::new("Web App", None, 101).unwrap();

    let mut r_mod = Route::new(
        p1.id,
        DomainName::parse("api.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
        TlsMode::InternalCa,
        100,
    )
    .with_options(
        true,
        vec![
            HeaderRule::new(
                "Authorization",
                "Bearer SECRET_TOKEN_BEFORE",
                HeaderDirection::Request,
            ),
            HeaderRule::new("X-Public", "alpha", HeaderDirection::Response),
        ],
    );
    r_mod.status = RouteStatus::Active;

    let r_removed = Route::new(
        p1.id,
        DomainName::parse("old.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 5000).unwrap(),
        TlsMode::Disabled,
        100,
    );

    let d1 = DomainRegistryEntry::new(
        r_mod.domain.clone(),
        None,
        Some(r_mod.id),
        Some(p1.id),
        None,
        100,
    );

    let (base_snap, red_base) = ManagedStateSnapshot::from_live_state(
        std::slice::from_ref(&p1),
        &[r_mod.clone(), r_removed],
        &[d1],
        "api.localhost {\n  reverse_proxy 127.0.0.1:4000\n}\nold.localhost {\n  reverse_proxy 127.0.0.1:5000\n}\n",
    );

    let mut p1_renamed = p1.clone();
    p1_renamed.name = "Core API v2".to_string();

    let mut r_mod_after = r_mod.clone();
    r_mod_after.project_id = p2.id;
    r_mod_after.target = UpstreamTarget::new("127.0.0.1", 4001).unwrap();
    r_mod_after.tls_mode = TlsMode::Disabled;
    r_mod_after.status = RouteStatus::Inactive;
    r_mod_after.websocket_support = false;
    r_mod_after.custom_headers = vec![
        HeaderRule::new("X-API-Key", "SUPER_SECRET_KEY", HeaderDirection::Request),
        HeaderRule::new("X-Public", "beta", HeaderDirection::Response),
    ];

    let r_added = Route::new(
        p2.id,
        DomainName::parse("new.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
        TlsMode::InternalCa,
        200,
    );
    let d2 = DomainRegistryEntry::new(
        r_added.domain.clone(),
        Some("127.0.0.1".parse().unwrap()),
        Some(r_added.id),
        Some(p2.id),
        None,
        200,
    );

    let (target_snap, red_target) = ManagedStateSnapshot::from_live_state(
        &[p1_renamed, p2],
        &[r_mod_after, r_added],
        &[d2],
        "api.localhost {\n  reverse_proxy 127.0.0.1:4001\n}\nnew.localhost {\n  reverse_proxy 127.0.0.1:8080\n}\n",
    );

    let serialized_base = serde_json::to_string(&base_snap).unwrap();
    let serialized_target = serde_json::to_string(&target_snap).unwrap();
    assert!(!serialized_base.contains("SECRET_TOKEN_BEFORE"));
    assert!(!serialized_target.contains("SUPER_SECRET_KEY"));
    assert_eq!(red_base, 1);
    assert_eq!(red_target, 1);

    let report = compute_config_diff(
        &base_snap,
        &target_snap,
        sample_meta(),
        red_base + red_target,
    );
    assert!(report.has_changes);
    assert_eq!(report.routes_added, 1);
    assert_eq!(report.routes_removed, 1);
    assert_eq!(report.routes_modified, 1);
    assert_eq!(report.projects_changed, 2);
    assert_eq!(report.domains_changed, 2);
    assert_eq!(report.redacted_headers_count, 2);
    assert!(report.caddyfile_lines_added > 0);
    assert!(report.caddyfile_lines_removed > 0);
    assert!(report
        .unified_caddyfile_diff
        .contains("--- base\n+++ target\n"));

    let mod_entry = report
        .route_diffs
        .iter()
        .find(|r| r.domain == "api.localhost")
        .unwrap();
    let fields: Vec<&str> = mod_entry
        .field_changes
        .iter()
        .map(|f| f.field.as_str())
        .collect();
    assert_eq!(
        fields,
        vec![
            "target",
            "tls_mode",
            "status",
            "websocket_support",
            "project_id",
            "custom_headers"
        ]
    );
    let serialized_report = serde_json::to_string(&report).unwrap();
    assert!(!serialized_report.contains("SECRET_TOKEN_BEFORE"));
    assert!(!serialized_report.contains("SUPER_SECRET_KEY"));
}

#[test]
fn test_legacy_routes_only_snapshot_skips_project_and_domain_diffs() {
    let p = Project::new("App", None, 100).unwrap();
    let r = Route::new(
        p.id,
        DomainName::parse("app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    let d = DomainRegistryEntry::new(r.domain.clone(), None, Some(r.id), Some(p.id), None, 100);

    let (legacy_base, _) = ManagedStateSnapshot::from_routes_only(
        std::slice::from_ref(&r),
        "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
    );
    let (live_target, _) = ManagedStateSnapshot::from_live_state(
        &[p],
        &[r],
        &[d],
        "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
    );

    let report = compute_config_diff(&legacy_base, &live_target, sample_meta(), 0);
    assert!(!report.includes_projects_and_domains);
    assert!(!report.has_changes);
    assert!(report.project_diffs.is_empty());
    assert!(report.domain_diffs.is_empty());
}

#[test]
fn test_unified_diff_max_lines_fallback_guard() {
    let big_before = (0..=MAX_DIFF_LINES)
        .map(|i| format!("line-{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let big_after = format!("{big_before}\nextra-line");
    let (hunks, added, removed) = compute_unified_line_diff(&big_before, &big_after, 3);
    assert_eq!(hunks.len(), 1);
    assert_eq!(removed, MAX_DIFF_LINES + 1);
    assert_eq!(added, MAX_DIFF_LINES + 2);
}

#[test]
fn test_redact_caddyfile_sensitive_headers_single_and_block() {
    let raw = "\
app.localhost {
    reverse_proxy 127.0.0.1:4000 {
        header_up Authorization \"Bearer TOP_SECRET_1\"
        header_down +Set-Cookie \"sid=SECRET_COOKIE\"
        header_up X-Public \"visible-value\"
    }
    header @api X-API-Key \"SECRET_MATCHER\"
    header {
        Authorization \"Bearer BLOCK_SECRET\"
        X-Custom \"public-block-val\"
    }
}
";
    let redacted = redact_caddyfile_sensitive_headers(raw);
    assert!(!redacted.contains("TOP_SECRET_1"));
    assert!(!redacted.contains("SECRET_COOKIE"));
    assert!(!redacted.contains("SECRET_MATCHER"));
    assert!(!redacted.contains("BLOCK_SECRET"));
    assert!(redacted.contains("header_up Authorization \"[REDACTED]\""));
    assert!(redacted.contains("header_down +Set-Cookie \"[REDACTED]\""));
    assert!(redacted.contains("header @api X-API-Key \"[REDACTED]\""));
    assert!(redacted.contains("Authorization \"[REDACTED]\""));
    assert!(redacted.contains("header_up X-Public \"visible-value\""));
    assert!(redacted.contains("X-Custom \"public-block-val\""));
}

#[test]
fn test_unified_line_diff_hunks_crlf_and_usize_max_context() {
    let before_crlf = "l1\r\nl2\r\nl3\r\nl4\r\nl5\r\nl6\r\nl7\r\nl8\r\nl9\r\nl10\r\n";
    let after_lf = "l1\nl2-mod\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10-mod\n";
    let (hunks, added, removed) = compute_unified_line_diff(before_crlf, after_lf, 1);
    assert_eq!(
        hunks.len(),
        2,
        "separated edits with context=1 should form 2 hunks"
    );
    assert_eq!(added, 2);
    assert_eq!(removed, 2);

    // Overflow safety with usize::MAX context_lines
    let (safe_hunks, _, _) = compute_unified_line_diff("a\n", "b\n", usize::MAX);
    assert_eq!(safe_hunks.len(), 1);

    // Pure addition header formatting: old_start=0, old_count=0
    let (pure_add, a2, r2) = compute_unified_line_diff("", "hello\n", 3);
    assert_eq!((a2, r2), (1, 0));
    assert_eq!(pure_add[0].old_start, 0);
    assert_eq!(pure_add[0].old_count, 0);
    assert_eq!(pure_add[0].new_start, 1);
    assert_eq!(pure_add[0].new_count, 1);
}

#[test]
fn test_redact_caddy_json_http_headers_preserves_load_files_paths() {
    let mut root = serde_json::json!({
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "routes": [{
                            "handle": [{
                                "handler": "subroute",
                                "routes": [{
                                    "handle": [{
                                        "handler": "reverse_proxy",
                                        "headers": {
                                            "request": {
                                                "set": {
                                                    "Authorization": ["Bearer SUPER_SECRET_TOKEN"],
                                                    "X-Public": ["hello"]
                                                }
                                            },
                                            "response": {
                                                "add": {
                                                    "Set-Cookie": ["sid=secret-cookie"]
                                                }
                                            }
                                        }
                                    }]
                                }]
                            }]
                        }]
                    }
                }
            },
            "tls": {
                "certificates": {
                    "load_files": [{
                        "certificate": "/certs/cert-1.crt",
                        "key": "/runtime/tls/cert-1.key"
                    }]
                }
            }
        }
    });

    assert!(redact_caddy_json_http_headers(&mut root));
    let rendered = root.to_string();
    assert!(!rendered.contains("SUPER_SECRET_TOKEN"));
    assert!(!rendered.contains("secret-cookie"));
    assert!(rendered.contains("hello"));
    assert_eq!(
        root["apps"]["tls"]["certificates"]["load_files"][0]["key"],
        "/runtime/tls/cert-1.key"
    );
}

#[test]
fn test_redact_wildcard_path_question_and_static_response_headers() {
    let cf = "\
app.localhost {
    header * Authorization \"Bearer WILDCARD_SECRET\"
    header /api/* X-Api-Key \"PATH_SECRET\"
    header ?Authorization \"Bearer DEFAULT_SECRET\"
}
";
    let redacted_cf = redact_caddyfile_sensitive_headers(cf);
    assert!(!redacted_cf.contains("WILDCARD_SECRET"));
    assert!(!redacted_cf.contains("PATH_SECRET"));
    assert!(!redacted_cf.contains("DEFAULT_SECRET"));
    assert!(redacted_cf.contains("header * Authorization \"[REDACTED]\""));
    assert!(redacted_cf.contains("header /api/* X-Api-Key \"[REDACTED]\""));
    assert!(redacted_cf.contains("header ?Authorization \"[REDACTED]\""));

    let mut static_resp = serde_json::json!({
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "routes": [{
                            "handle": [{
                                "handler": "static_response",
                                "status_code": 200,
                                "headers": {
                                    "Set-Cookie": ["sid=top-secret-cookie"],
                                    "X-Safe": ["ok"]
                                }
                            }]
                        }]
                    }
                }
            }
        }
    });
    assert!(redact_caddy_json_http_headers(&mut static_resp));
    let rendered = static_resp.to_string();
    assert!(!rendered.contains("top-secret-cookie"));
    assert!(rendered.contains("ok"));
}
