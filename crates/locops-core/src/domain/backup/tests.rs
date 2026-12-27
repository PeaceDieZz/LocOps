use std::collections::BTreeSet;

use super::*;
use crate::domain::config_history::RouteFirewallRuleSnapshot;
use crate::domain::models::{
    DomainName, HeaderDirection, HeaderRule, Project, ProjectId, Route, RouteId, RouteStatus,
    TlsMode, UpstreamTarget,
};

fn sample_route(id: RouteId, project_id: ProjectId, domain: &str, secret: &str) -> Route {
    let mut route = Route::new(
        project_id,
        DomainName::parse(domain).unwrap(),
        UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
        TlsMode::InternalCa,
        1_700_000_000,
    );
    route.id = id;
    route.status = RouteStatus::Active;
    route.custom_headers = vec![
        HeaderRule::new("Authorization", secret, HeaderDirection::Request),
        HeaderRule::new("X-Public-Env", "staging", HeaderDirection::Response),
    ];
    route
}

#[test]
fn redacts_sensitive_route_headers_in_plaintext_payload() {
    let proj = Project::new("Web", None, 1_700_000_000).unwrap();
    let route = sample_route(
        RouteId::new(),
        proj.id,
        "api.localhost",
        "Bearer top-secret",
    );

    let (item, secrets) = redact_route_for_backup(&route);
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].0, "Authorization");
    assert_eq!(secrets[0].2, "Bearer top-secret");

    let serialized = serde_json::to_string(&item).unwrap();
    assert!(!serialized.contains("top-secret"));
    assert!(serialized.contains(REDACTED_HEADER_PLACEHOLDER));
    assert!(serialized.contains("staging"));
}

#[test]
fn materialize_never_imports_literal_redacted_placeholder() {
    let proj = Project::new("Web", None, 1_700_000_000).unwrap();
    let route_id = RouteId::new();
    let existing = sample_route(route_id, proj.id, "api.localhost", "Bearer local-token");
    let (backup_item, _) = redact_route_for_backup(&existing);

    // Merge with existing local route preserves the local real secret
    let (merged, skipped_merge) = materialize_imported_routes(
        std::slice::from_ref(&backup_item),
        std::slice::from_ref(&existing),
        BackupRestoreMode::Merge,
        None,
    );
    assert_eq!(skipped_merge, 0);
    assert_eq!(
        merged[0]
            .custom_headers
            .iter()
            .find(|h| h.name == "Authorization")
            .unwrap()
            .value,
        "Bearer local-token"
    );

    // Replace without unlocked secrets drops sensitive header instead of injecting [REDACTED]
    let (replaced, skipped_replace) = materialize_imported_routes(
        &[backup_item],
        &[existing],
        BackupRestoreMode::Replace,
        None,
    );
    assert_eq!(skipped_replace, 1);
    assert!(replaced[0]
        .custom_headers
        .iter()
        .all(|h| h.value != REDACTED_HEADER_PLACEHOLDER));
    assert_eq!(replaced[0].custom_headers.len(), 1);
    assert_eq!(replaced[0].custom_headers[0].name, "X-Public-Env");
}

#[test]
fn validates_schema_version_and_path_compatibility() {
    let bundle = LocOpsBackupBundle {
        schema_version: 99,
        app_version: "0.1.0".to_string(),
        created_at_epoch_s: 1_700_000_000,
        source_platform: "windows".to_string(),
        includes_encrypted_secrets: false,
        payload_sha256: "abc".to_string(),
        payload: BackupPayload::default(),
        encrypted_secrets: None,
    };
    assert!(validate_backup_bundle_schema(&bundle).is_err());

    assert!(is_cross_platform_path_incompatible(
        "windows",
        "linux",
        r"C:\tools\caddy.exe"
    ));
    assert!(is_cross_platform_path_incompatible(
        "linux",
        "windows",
        "/usr/local/bin/caddy"
    ));
    assert!(!is_cross_platform_path_incompatible(
        "windows",
        "windows",
        r"C:\tools\caddy.exe"
    ));
}

#[test]
fn sanitizes_sensitive_headers_in_caddyfile_and_json_saved_configs() {
    let caddy = sanitize_saved_config_content_for_backup(
        "caddyfile",
        "api.localhost {\n\treverse_proxy 127.0.0.1:8080 {\n\t\theader_up Authorization \"Bearer abc123\"\n\t}\n}\n",
    );
    assert!(!caddy.contains("abc123"));
    assert!(caddy.contains(REDACTED_HEADER_PLACEHOLDER));

    let json_raw = r#"{
        "apps": {
            "http": {
                "routes": [{
                    "handle": [{
                        "handler": "reverse_proxy",
                        "headers": {
                            "request": {
                                "set": {
                                    "Authorization": ["Bearer json-secret-xyz"],
                                    "X-Trace": ["ok-public"]
                                }
                            }
                        }
                    }]
                }]
            }
        }
    }"#;
    let json_clean = sanitize_saved_config_content_for_backup("json", json_raw);
    assert!(!json_clean.contains("json-secret-xyz"));
    assert!(json_clean.contains(REDACTED_HEADER_PLACEHOLDER));
    assert!(json_clean.contains("ok-public"));

    // Nested sensitive object keys & unparseable JSON fail-closed check
    let nested_json = r#"{
        "authentication": {
            "providers": {
                "http_basic": {
                    "accounts": [{ "password": "nested-password-999" }]
                }
            }
        },
        "auth_headers": {
            "Authorization": ["Bearer nested-bearer-888"]
        }
    }"#;
    let nested_clean = sanitize_saved_config_content_for_backup("json", nested_json);
    assert!(!nested_clean.contains("nested-password-999"));
    assert!(!nested_clean.contains("nested-bearer-888"));

    let broken_json = "{\"token\": \"leaked-raw-secret\", broken}";
    let broken_clean = sanitize_saved_config_content_for_backup("json", broken_json);
    assert!(!broken_clean.contains("leaked-raw-secret"));
}

#[test]
fn rejects_caddyfile_injection_and_malformed_schema_inputs() {
    let proj = Project::new("Core", None, 100).unwrap();
    let mut route = sample_route(RouteId::new(), proj.id, "api.localhost", "ok");
    route.custom_headers.clear();
    let (mut route_item, _) = redact_route_for_backup(&route);

    let make_bundle =
        |r: BackupRouteItem, cert: Option<BackupCertificateItem>| LocOpsBackupBundle {
            schema_version: BACKUP_SCHEMA_VERSION,
            app_version: "0.1.0".to_string(),
            created_at_epoch_s: 100,
            source_platform: "windows".to_string(),
            includes_encrypted_secrets: false,
            payload_sha256: "abc".to_string(),
            payload: BackupPayload {
                settings: None,
                projects: vec![BackupProjectItem {
                    id: proj.id.to_string(),
                    name: proj.name.clone(),
                    root_path: None,
                    icon: proj.icon.clone(),
                    icon_color: proj.icon_color.clone(),
                    sort_order: 0,
                    created_at_epoch_s: 100,
                }],
                routes: vec![r],
                domains: Vec::new(),
                saved_configs: Vec::new(),
                certificates: cert.into_iter().collect(),
                route_firewall_rules: Vec::new(),
            },
            encrypted_secrets: None,
        };

    // Target host newline/brace injection
    route_item.target_host = "127.0.0.1\n}\n:8088 { file_server / }".to_string();
    assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

    // Header name whitespace / quote injection
    route_item.target_host = "127.0.0.1".to_string();
    route_item.custom_headers = vec![BackupRouteHeaderItem {
        name: "X-Test {bad}".to_string(),
        value: "ok".to_string(),
        direction: HeaderDirection::Request,
        redacted: false,
    }];
    assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

    // Header value quote breakout
    route_item.custom_headers = vec![BackupRouteHeaderItem {
        name: "X-Test".to_string(),
        value: "foo\" } evil {".to_string(),
        direction: HeaderDirection::Request,
        redacted: false,
    }];
    assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

    // Orphan project_id reference
    route_item.custom_headers.clear();
    route_item.project_id = ProjectId::new().to_string();
    assert!(validate_backup_bundle_schema(&make_bundle(route_item.clone(), None)).is_err());

    // Multi-block PEM containing embedded PRIVATE KEY inside certificate_pem
    route_item.project_id = proj.id.to_string();
    let bad_cert = BackupCertificateItem {
        id: "cert-1".to_string(),
        subject_cn: "test.local".to_string(),
        sans: Vec::new(),
        issuer: "Issuer".to_string(),
        not_before_epoch_s: 100,
        not_after_epoch_s: 200,
        serial_number: "01".to_string(),
        fingerprint_sha256: "AA:BB".to_string(),
        key_algorithm: "RSA".to_string(),
        certificate_pem: "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n-----END CERTIFICATE-----".to_string(),
        has_encrypted_private_key: false,
        created_at_epoch_s: 100,
    };
    assert!(validate_backup_bundle_schema(&make_bundle(route_item, Some(bad_cert))).is_err());
}

#[test]
fn preview_computes_cross_platform_diff_conflicts_and_unlocked_secret_headers() {
    let proj = Project::new("Web", None, 100).unwrap();
    let local_route = sample_route(RouteId::new(), proj.id, "api.localhost", "Bearer local");
    let imported_route = sample_route(
        local_route.id,
        proj.id,
        "api.localhost",
        "Bearer new-secret",
    );
    let (backup_route, _) = redact_route_for_backup(&imported_route);

    let mut decrypted = DecryptedHeaderSecretMap::new();
    decrypted.insert(
        (
            imported_route.id.to_string(),
            "authorization".to_string(),
            HeaderDirection::Request,
        ),
        "Bearer new-secret".to_string(),
    );

    let (mat, skipped) = materialize_imported_routes(
        std::slice::from_ref(&backup_route),
        std::slice::from_ref(&local_route),
        BackupRestoreMode::Merge,
        Some(&decrypted),
    );
    assert_eq!(skipped, 0);
    assert_eq!(mat[0].custom_headers[0].value, "Bearer new-secret");

    let bundle = LocOpsBackupBundle {
        schema_version: BACKUP_SCHEMA_VERSION,
        app_version: "0.1.0".to_string(),
        created_at_epoch_s: 1_700_000_000,
        source_platform: "windows".to_string(),
        includes_encrypted_secrets: true,
        payload_sha256: "1234567890abcdef".to_string(),
        payload: BackupPayload {
            settings: Some(BackupSettingsSnapshot {
                schema_version: 1,
                locale: "ru-RU".to_string(),
                theme_id: "locops-graphite".to_string(),
                density: "compact".to_string(),
                minimize_to_tray: true,
                caddy_binary_path: Some(r"C:\caddy\caddy.exe".to_string()),
                notifications: BackupNotificationSettings {
                    enabled: true,
                    desktop_alerts: true,
                    gateway_events: true,
                    project_events: true,
                    certificate_expiry: true,
                },
                backup_retention_count: None,
                check_updates_on_startup: None,
            }),
            projects: vec![BackupProjectItem {
                id: proj.id.to_string(),
                name: proj.name.clone(),
                root_path: None,
                icon: proj.icon.clone(),
                icon_color: proj.icon_color.clone(),
                sort_order: 0,
                created_at_epoch_s: 100,
            }],
            routes: vec![backup_route],
            domains: Vec::new(),
            saved_configs: vec![BackupSavedConfigItem {
                id: "cfg-new".to_string(),
                name: "NewPreset".to_string(),
                description: None,
                source_format: "caddyfile".to_string(),
                raw_content: "api.localhost { reverse_proxy 127.0.0.1:8080 }".to_string(),
                routes: Vec::new(),
                preserved_directives: Vec::new(),
                config_hash: "h".to_string(),
                created_at_epoch_s: 100,
                updated_at_epoch_s: 100,
            }],
            certificates: Vec::new(),
            route_firewall_rules: Vec::new(),
        },
        encrypted_secrets: Some(EncryptedSecretsEnvelope {
            format_version: 1,
            algorithm: "argon2id-aes256gcm-v1".to_string(),
            kdf_memory_kib: 19_456,
            kdf_iterations: 2,
            kdf_parallelism: 1,
            salt_b64: "s".to_string(),
            nonce_b64: "n".to_string(),
            ciphertext_b64: "c".to_string(),
            tls_key_count: 0,
            sensitive_header_count: 1,
        }),
    };

    let cur_settings = BackupSettingsSnapshot {
        schema_version: 2,
        locale: "en-US".to_string(),
        theme_id: "locops-graphite".to_string(),
        density: "comfortable".to_string(),
        minimize_to_tray: true,
        caddy_binary_path: None,
        notifications: BackupNotificationSettings {
            enabled: true,
            desktop_alerts: true,
            gateway_events: true,
            project_events: true,
            certificate_expiry: true,
        },
        backup_retention_count: Some(DEFAULT_BACKUP_RETENTION_COUNT),
        check_updates_on_startup: Some(false),
    };

    let existing_saved = BTreeSet::from(["cfg-old".to_string()]);
    let preview = build_backup_import_preview(BackupPreviewInput {
        bundle: &bundle,
        integrity_valid: true,
        current_platform: "linux",
        restore_mode: BackupRestoreMode::Merge,
        sections: BackupRestoreSections::default(),
        current_settings: &cur_settings,
        current_projects: &[proj],
        current_routes: &[local_route],
        current_domains: &[],
        current_caddyfile: "",
        candidate_caddyfile_fn: &|_| {
            "api.localhost {\n reverse_proxy 127.0.0.1:8080\n}".to_string()
        },
        existing_saved_config_ids: &existing_saved,
        existing_custom_cert_fingerprints: &BTreeSet::new(),
        existing_firewall_rule_ids: &BTreeSet::new(),
        missing_project_root_paths: &[],
        decrypted_headers: Some(&decrypted),
        unlocked_tls_keys_count: 0,
        unlocked_sensitive_headers_count: 1,
        passphrase_error: None,
    });

    assert!(preview.can_apply);
    assert!(preview.secrets_unlocked);
    assert_eq!(preview.saved_configs_added, 1);
    assert!(preview
        .warnings
        .iter()
        .any(|w| w.code == BackupWarningCode::CaddyBinaryPathCleared));
    assert!(preview
        .warnings
        .iter()
        .any(|w| w.code == BackupWarningCode::CrossPlatformMigration));
    assert!(!preview.conflicts.is_empty());
    assert!(preview.config_diff.is_some());
    assert!(preview.settings_diff.iter().any(|d| d.field == "locale"));
    assert!(!preview
        .settings_diff
        .iter()
        .any(|d| d.field == "backup_retention_count"));

    // Verify compute_settings_diff detects changes in backup_retention_count
    let mut custom_snap = cur_settings.clone();
    custom_snap.backup_retention_count = Some(50);
    let (_, diff_rows, _) =
        compute_settings_diff(&cur_settings, &custom_snap, "windows", "windows");
    assert!(diff_rows
        .iter()
        .any(|d| d.field == "backup_retention_count" && d.before == "20" && d.after == "50"));

    // Verify validate_backup_bundle_schema rejects v3 settings & out-of-range backupRetentionCount (3..=100)
    let mut bad_ver_bundle = bundle.clone();
    bad_ver_bundle
        .payload
        .settings
        .as_mut()
        .unwrap()
        .schema_version = 3;
    assert!(validate_backup_bundle_schema(&bad_ver_bundle).is_err());

    for invalid_ret in [2, 101] {
        let mut bad_ret_bundle = bundle.clone();
        bad_ret_bundle
            .payload
            .settings
            .as_mut()
            .unwrap()
            .backup_retention_count = Some(invalid_ret);
        assert!(
            validate_backup_bundle_schema(&bad_ret_bundle).is_err(),
            "retention {invalid_ret} must be rejected"
        );
    }
}

#[test]
fn route_firewall_rules_backward_compat_validation_and_preview_counts() {
    use crate::domain::firewall::FirewallAction;
    use crate::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};

    // 1. Old backup JSON without `route_firewall_rules` or `restore_firewall_rules` deserializes cleanly
    let legacy_json = r#"{
        "settings": null,
        "projects": [],
        "routes": [],
        "domains": [],
        "saved_configs": [],
        "certificates": []
    }"#;
    let legacy_payload: BackupPayload =
        serde_json::from_str(legacy_json).expect("legacy BackupPayload must deserialize");
    assert!(legacy_payload.route_firewall_rules.is_empty());

    let legacy_sections_json = r#"{
        "restore_settings": true,
        "restore_managed_config": true,
        "restore_saved_configs": true,
        "restore_certificates": true,
        "restore_secrets": true,
        "apply_to_gateway": true
    }"#;
    let legacy_sections: BackupRestoreSections = serde_json::from_str(legacy_sections_json)
        .expect("legacy BackupRestoreSections must deserialize");
    assert!(legacy_sections.restore_firewall_rules);

    // 2. Empty `route_firewall_rules` is omitted from serialized JSON (preserves existing bundle checksums)
    let serialized = serde_json::to_string(&legacy_payload).unwrap();
    assert!(!serialized.contains("route_firewall_rules"));

    // 3. Schema validation accepts valid firewall rules and rejects malformed ones
    let rid = RouteId::new();
    let pid = ProjectId::new();
    let valid_rule = RouteFirewallRuleSnapshot {
        rule_id: format!("locops-route-{}-port-8443", rid),
        route_id: rid.to_string(),
        display_name: "LocOps Route 8443".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 8443,
        profile: FirewallProfile::Private,
        remote_ips: vec!["127.0.0.1".to_string()],
    };
    let mut bundle = LocOpsBackupBundle {
        schema_version: BACKUP_SCHEMA_VERSION,
        app_version: "0.1.0".to_string(),
        created_at_epoch_s: 100,
        source_platform: "windows".to_string(),
        includes_encrypted_secrets: false,
        payload_sha256: "abc".to_string(),
        payload: BackupPayload {
            route_firewall_rules: vec![
                valid_rule.clone(),
                RouteFirewallRuleSnapshot {
                    rule_id: format!("locops-route-{}-port-9443", rid),
                    port: 9443,
                    ..valid_rule.clone()
                },
            ],
            ..BackupPayload::default()
        },
        encrypted_secrets: None,
    };
    assert!(validate_backup_bundle_schema(&bundle).is_ok());

    // Reject port 0
    let mut bad_port = bundle.clone();
    bad_port.payload.route_firewall_rules[0].port = 0;
    assert!(validate_backup_bundle_schema(&bad_port).is_err());

    // Reject empty rule_id
    let mut bad_id = bundle.clone();
    bad_id.payload.route_firewall_rules[0].rule_id = "   ".to_string();
    assert!(validate_backup_bundle_schema(&bad_id).is_err());

    // 4. Preview accurately counts total and missing firewall rules
    let cur_settings = BackupSettingsSnapshot {
        schema_version: 2,
        locale: "en-US".to_string(),
        theme_id: "locops-graphite".to_string(),
        density: "comfortable".to_string(),
        minimize_to_tray: true,
        caddy_binary_path: None,
        notifications: BackupNotificationSettings {
            enabled: true,
            desktop_alerts: true,
            gateway_events: true,
            project_events: true,
            certificate_expiry: true,
        },
        backup_retention_count: Some(DEFAULT_BACKUP_RETENTION_COUNT),
        check_updates_on_startup: None,
    };
    let existing_fw = BTreeSet::from([valid_rule.rule_id.clone()]);
    let preview = build_backup_import_preview(BackupPreviewInput {
        bundle: &bundle,
        integrity_valid: true,
        current_platform: "windows",
        restore_mode: BackupRestoreMode::Merge,
        sections: BackupRestoreSections::default(),
        current_settings: &cur_settings,
        current_projects: &[],
        current_routes: &[],
        current_domains: &[],
        current_caddyfile: "",
        candidate_caddyfile_fn: &|_| String::new(),
        existing_saved_config_ids: &BTreeSet::new(),
        existing_custom_cert_fingerprints: &BTreeSet::new(),
        existing_firewall_rule_ids: &existing_fw,
        missing_project_root_paths: &[],
        decrypted_headers: None,
        unlocked_tls_keys_count: 0,
        unlocked_sensitive_headers_count: 0,
        passphrase_error: None,
    });
    assert!(preview.has_managed_config);
    assert_eq!(preview.firewall_rules_count, 2);
    assert_eq!(preview.missing_firewall_rules_count, 1);
    let _ = pid;
    bundle.payload.route_firewall_rules.clear();
}
