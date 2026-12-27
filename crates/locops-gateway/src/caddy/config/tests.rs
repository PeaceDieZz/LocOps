use std::collections::HashMap;
use std::sync::Arc;

use locops_core::domain::{
    AppError, CaddyConfigSourceFormat, DomainName, GatewayConfigSnapshot, GatewayManagementMode,
    HeaderDirection, HeaderRule, ProjectId, Route, RouteStatus, TlsMode, UpstreamTarget,
};

use super::*;
use crate::caddy::admin_client::{MockCaddyAdminClient, DEFAULT_ADMIN_ENDPOINT};

#[test]
fn test_parser_extracts_caddyfile_reverse_proxy_and_preserves_directives() {
    let parser = CaddyConfigParser::new();
    let caddyfile = r#"
        # Global options
        {
            debug
        }

        api.locops.local {
            reverse_proxy 127.0.0.1:3000
            tls internal
            header Strict-Transport-Security "max-age=31536000;"
        }

        web.locops.local:8080 {
            reverse_proxy 127.0.0.1:5173
            encode gzip
        }
    "#;

    let (routes, preserved, diagnostics) = parser.parse_caddyfile(caddyfile);
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].domain.to_string(), "api.locops.local");
    assert_eq!(routes[0].target.address(), "127.0.0.1:3000");
    assert_eq!(routes[0].tls_mode, TlsMode::InternalCa);

    assert_eq!(routes[1].domain.to_string(), "web.locops.local");
    assert_eq!(routes[1].target.address(), "127.0.0.1:5173");
    assert_eq!(routes[1].tls_mode, TlsMode::Auto);

    // Verify unknown directives were preserved!
    assert!(preserved.iter().any(|d| d.contains("debug")));
    assert!(preserved
        .iter()
        .any(|d| d.contains("Strict-Transport-Security")));
    assert!(preserved.iter().any(|d| d.contains("encode gzip")));
    assert!(diagnostics.is_empty());
}

#[test]
fn test_generator_renders_clean_caddyfile() {
    let generator = CaddyConfigGenerator::new();
    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("app.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
        TlsMode::InternalCa,
        1000,
    )
    .with_options(
        true,
        vec![HeaderRule::new("X-Custom", "Val", HeaderDirection::Request)],
    );
    route.status = RouteStatus::Active;

    let rendered = generator.generate_caddyfile(&[route], &["debug".to_string()]);
    assert!(rendered.contains("debug"));
    assert!(rendered.contains("app.local {"));
    assert!(rendered.contains("reverse_proxy 127.0.0.1:4000 {"));
    assert!(rendered.contains("header_up X-Custom \"Val\""));
    assert!(rendered.contains("tls internal"));
}

#[test]
fn test_generator_renders_auto_tls_caddyfile() {
    let generator = CaddyConfigGenerator::new();
    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("example.com").unwrap(),
        UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
        TlsMode::Auto,
        1000,
    );
    route.status = RouteStatus::Active;

    let rendered = generator.generate_caddyfile(&[route], &[]);
    assert!(rendered.contains("example.com {"));
    assert!(rendered.contains("reverse_proxy 127.0.0.1:4000"));
    assert!(!rendered.contains("tls internal"));
    assert!(!rendered.contains("tls off"));
}

#[test]
fn test_validator_detects_duplicate_domain_and_invalid_port() {
    let validator = CaddyConfigValidator::new();
    let mut r1 = Route::new(
        ProjectId::new(),
        DomainName::parse("dup.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:3000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    r1.status = RouteStatus::Active;
    let mut r2 = Route::new(
        ProjectId::new(),
        DomainName::parse("dup.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    r2.status = RouteStatus::Active;

    let outcome = validator.validate(&[r1, r2], None).expect("validate");
    assert!(!outcome.is_valid);
    assert!(outcome.diagnostics[0].contains("Duplicate domain"));

    // Deserialized zero-port route exercises validator's structural port check
    let mut zero_port_json = serde_json::to_value(Route::new(
        ProjectId::new(),
        DomainName::parse("zero.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:3000").unwrap(),
        TlsMode::Disabled,
        1000,
    ))
    .unwrap();
    zero_port_json["target"]["port"] = serde_json::json!(0);
    let zero_port_route: Route = serde_json::from_value(zero_port_json).unwrap();
    let outcome_zero = validator
        .validate(&[zero_port_route], None)
        .expect("validate");
    assert!(!outcome_zero.is_valid);
    assert!(outcome_zero
        .diagnostics
        .iter()
        .any(|d| d.contains("port 0")));
}

#[test]
fn test_generator_custom_cert_and_disabled_tls() {
    let generator = CaddyConfigGenerator::new();
    let mut custom_route = Route::new(
        ProjectId::new(),
        DomainName::parse("secure.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
        TlsMode::CustomCert,
        1000,
    );
    custom_route.status = RouteStatus::Active;

    let mut plain_route = Route::new(
        ProjectId::new(),
        DomainName::parse("plain.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8081").unwrap(),
        TlsMode::Disabled,
        1000,
    );
    plain_route.status = RouteStatus::Active;

    let mut custom_certs = HashMap::new();
    custom_certs.insert(
        "secure.local".to_string(),
        (
            "/certs/secure.crt".to_string(),
            "/runtime-tls/secure.key".to_string(),
        ),
    );
    let preserved = vec![
        "@site(secure.local):tls /old/cert.pem /old/key.pem".to_string(),
        "@site(secure.local):encode gzip".to_string(),
    ];

    let rendered = generator.generate_caddyfile_with_custom_certs(
        &[custom_route, plain_route],
        &preserved,
        &custom_certs,
    );

    assert!(rendered.contains("tls \"/certs/secure.crt\" \"/runtime-tls/secure.key\""));
    assert!(!rendered.contains("/old/cert.pem"));
    assert!(rendered.contains("encode gzip"));
    assert!(rendered.contains("http://plain.local {"));
    assert!(!rendered.contains("@locops_block_ws"));
}

#[test]
fn test_websocket_support_false_emits_block_and_roundtrips_cleanly() {
    let generator = CaddyConfigGenerator::new();
    let parser = CaddyConfigParser::new();

    let mut ws_blocked = Route::new(
        ProjectId::new(),
        DomainName::parse("nows.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:4100").unwrap(),
        TlsMode::InternalCa,
        1000,
    )
    .with_options(false, Vec::new());
    ws_blocked.status = RouteStatus::Active;

    let rendered = generator.generate_caddyfile(&[ws_blocked], &[]);
    assert!(rendered.contains("@locops_block_ws {"));
    assert!(rendered.contains("header Connection *Upgrade*"));
    assert!(rendered.contains("header Upgrade websocket"));
    assert!(rendered.contains("respond @locops_block_ws 403"));
    assert!(rendered.contains("reverse_proxy 127.0.0.1:4100"));

    let (parsed_routes, preserved, diagnostics) = parser.parse_caddyfile(&rendered);
    assert!(
        diagnostics.is_empty(),
        "unexpected diagnostics: {diagnostics:?}"
    );
    assert!(
        preserved.is_empty(),
        "websocket block must not leak into preserved_directives: {preserved:?}"
    );
    assert_eq!(parsed_routes.len(), 1);
    assert_eq!(parsed_routes[0].domain.as_str(), "nows.localhost");
    assert!(!parsed_routes[0].websocket_support);
}

#[derive(Debug)]
struct ScriptedAdminClient {
    load_responses: parking_lot::Mutex<std::collections::VecDeque<Result<(), AppError>>>,
    loaded_bodies: parking_lot::Mutex<Vec<String>>,
}

impl ScriptedAdminClient {
    fn new(responses: Vec<Result<(), AppError>>) -> Self {
        Self {
            load_responses: parking_lot::Mutex::new(responses.into()),
            loaded_bodies: parking_lot::Mutex::new(Vec::new()),
        }
    }
}

impl crate::caddy::admin_client::CaddyAdminClientPort for ScriptedAdminClient {
    fn probe_admin_api(
        &self,
        endpoint: &str,
        _timeout_ms: u64,
    ) -> locops_core::domain::AdminApiStatus {
        locops_core::domain::AdminApiStatus::Reachable {
            endpoint: endpoint.to_string(),
        }
    }

    fn get_active_config_json(
        &self,
        _endpoint: &str,
        _timeout_ms: u64,
    ) -> Result<Option<String>, AppError> {
        Ok(None)
    }

    fn load_config(
        &self,
        _endpoint: &str,
        body: &str,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> Result<(), AppError> {
        self.loaded_bodies.lock().push(body.to_string());
        self.load_responses
            .lock()
            .pop_front()
            .unwrap_or_else(|| Err(AppError::gateway("unexpected extra /load call")))
    }

    fn adapt_caddyfile(
        &self,
        _endpoint: &str,
        _caddyfile: &str,
        _timeout_ms: u64,
    ) -> Result<String, AppError> {
        Err(AppError::platform("adapt unused in scripted test"))
    }

    fn get_pki_ca(
        &self,
        _endpoint: &str,
        _ca_id: &str,
        _timeout_ms: u64,
    ) -> Result<crate::caddy::admin_client::CaddyPkiCaResponse, AppError> {
        Err(AppError::gateway("unused in test"))
    }

    fn get_pki_ca_certificates(
        &self,
        _endpoint: &str,
        _ca_id: &str,
        _timeout_ms: u64,
    ) -> Result<String, AppError> {
        Err(AppError::gateway("unused in test"))
    }
}

#[test]
fn test_service_apply_load_failure_triggers_successful_auto_rollback() {
    let client = Arc::new(ScriptedAdminClient::new(vec![
        Err(AppError::gateway("syntax error in candidate")),
        Ok(()),
    ]));
    let service = CaddyConfigService::new(client.clone());

    let mut history = Vec::new();
    let mut active = GatewayConfigSnapshot {
        id: "snap-initial".to_string(),
        timestamp_epoch_s: 100,
        routes: Vec::new(),
        config_hash: "hash0".to_string(),
        mode: GatewayManagementMode::LocOpsManaged,
    };

    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("fail.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    route.status = RouteStatus::Active;

    let outcome = service
        .apply(
            &[route],
            &[],
            "http://127.0.0.1:2019",
            None,
            &mut history,
            &mut active,
        )
        .expect("auto-rollback should return Ok(ApplyOutcome::failure)");

    assert!(!outcome.applied);
    assert!(outcome.message.contains("Automatically rolled back"));
    assert!(history.is_empty());
    assert_eq!(active.id, "snap-initial");
    assert_eq!(client.loaded_bodies.lock().len(), 2);
}

#[test]
fn test_service_apply_load_and_rollback_both_fail_returns_err() {
    let client = Arc::new(ScriptedAdminClient::new(vec![
        Err(AppError::gateway("candidate rejected")),
        Err(AppError::gateway("caddy crashed during rollback")),
    ]));
    let service = CaddyConfigService::new(client);

    let mut history = Vec::new();
    let mut active = GatewayConfigSnapshot {
        id: "snap-initial".to_string(),
        timestamp_epoch_s: 100,
        routes: Vec::new(),
        config_hash: "hash0".to_string(),
        mode: GatewayManagementMode::LocOpsManaged,
    };

    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("broken.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    route.status = RouteStatus::Active;

    let err = service
        .apply(
            &[route],
            &[],
            "http://127.0.0.1:2019",
            None,
            &mut history,
            &mut active,
        )
        .expect_err("double failure must return distinct Err");

    assert!(err.to_string().contains("automatic rollback"));
    assert!(history.is_empty());
    assert_eq!(active.id, "snap-initial");
}

#[test]
fn test_service_apply_and_rollback_workflow() {
    let mock_client = Arc::new(MockCaddyAdminClient::reachable(Some("{}")));
    let service = CaddyConfigService::new(mock_client.clone());

    let mut history = Vec::new();
    let mut active = GatewayConfigSnapshot {
        id: "snap-initial".to_string(),
        timestamp_epoch_s: 100,
        routes: Vec::new(),
        config_hash: "hash0".to_string(),
        mode: GatewayManagementMode::LocOpsManaged,
    };

    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("test.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:5000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    route.status = RouteStatus::Active;

    // 1. Apply
    let outcome = service
        .apply(
            std::slice::from_ref(&route),
            &[],
            "http://127.0.0.1:2019",
            None,
            &mut history,
            &mut active,
        )
        .expect("apply");

    assert!(outcome.applied);
    assert_eq!(outcome.active_routes_count, 1);
    assert_eq!(active.routes.len(), 1);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, "snap-initial");

    // 2. Rollback
    let rb = service
        .rollback(
            "http://127.0.0.1:2019",
            None,
            &[],
            &mut history,
            &mut active,
        )
        .expect("rollback");

    assert!(rb.restored);
    assert_eq!(rb.restored_snapshot_id, "snap-initial");
    assert_eq!(active.routes.len(), 0);
}

#[test]
fn test_convert_config_format_roundtrip_and_lossy_warning() {
    let admin = Arc::new(MockCaddyAdminClient::unreachable("offline test"));
    let service = CaddyConfigService::new(admin);

    let caddyfile = "app.localhost {\n    reverse_proxy 127.0.0.1:4000\n    tls internal\n}\n";
    let to_json = service
        .convert_config_format(
            caddyfile,
            CaddyConfigSourceFormat::Caddyfile,
            CaddyConfigSourceFormat::Json,
            "http://127.0.0.1:2019",
            None,
        )
        .expect("convert caddyfile -> json offline");
    assert_eq!(to_json.target_format, CaddyConfigSourceFormat::Json);
    assert!(to_json.used_offline_fallback);
    assert!(to_json.converted_content.contains("app.localhost"));
    assert!(to_json.converted_content.contains("127.0.0.1:4000"));

    // Lossy JSON with custom top-level storage block must emit warnings instead of silent drop
    let complex_json = r#"{
        "storage": { "module": "file_system" },
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "listen": [":80", ":443"],
                        "routes": [{
                            "match": [{ "host": ["api.localhost"] }],
                            "handle": [{
                                "handler": "reverse_proxy",
                                "upstreams": [{ "dial": "127.0.0.1:8080" }]
                            }]
                        }]
                    }
                }
            }
        }
    }"#;
    let to_caddy = service
        .convert_config_format(
            complex_json,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            "http://127.0.0.1:2019",
            None,
        )
        .expect("convert json -> caddyfile");
    assert_eq!(to_caddy.target_format, CaddyConfigSourceFormat::Caddyfile);
    assert!(to_caddy.has_lossy_blocks);
    assert!(!to_caddy.warnings.is_empty());
    assert!(to_caddy.converted_content.contains("api.localhost"));

    let wire = serde_json::to_value(&to_caddy).expect("serialize ConfigConversionResult");
    assert!(wire.get("converted_content").is_some());
    assert_eq!(wire["target_format"], "caddyfile");
    assert_eq!(wire["has_lossy_blocks"], true);
    assert!(wire.get("used_offline_fallback").is_some());
    assert_eq!(wire["used_offline_fallback"], false);
    assert!(wire.get("convertedContent").is_none());
}

#[test]
fn test_complex_caddyfile_json_bidirectional_converter() {
    let admin = Arc::new(MockCaddyAdminClient::unreachable("offline test"));
    let service = CaddyConfigService::new(admin);

    let complex_caddyfile = r#"
{
admin 127.0.0.1:2019
email dev@locops.test
}

(cors_headers) {
header Access-Control-Allow-Origin "*"
}

:8080 {
root * /var/www/static
encode gzip zstd
file_server browse
}

api.local, admin.local {
tls internal
import cors_headers
@health path /health
handle @health {
    respond "ok" 200
}
handle_path /v1* {
    reverse_proxy 127.0.0.1:3001 127.0.0.1:3002 {
        lb_policy round_robin
        health_uri /ping
        header_up X-Real-IP "127.0.0.1"
        transport http {
            tls_insecure_skip_verify
        }
    }
}
redir /legacy /v1 permanent
}
"#;

    let json_res = service
        .convert_config_format(
            complex_caddyfile,
            CaddyConfigSourceFormat::Caddyfile,
            CaddyConfigSourceFormat::Json,
            "http://127.0.0.1:2019",
            None,
        )
        .expect("convert complex caddyfile -> json");
    assert!(json_res.used_offline_fallback);
    assert!(
        !json_res.has_lossy_blocks,
        "warnings: {:?}",
        json_res.warnings
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&json_res.converted_content).expect("valid JSON");
    assert!(parsed["apps"]["http"]["servers"]["locops"].is_object());
    assert!(parsed["apps"]["http"]["servers"]["srv1"].is_object());
    assert!(json_res.converted_content.contains("127.0.0.1:3002"));
    assert!(json_res.converted_content.contains("insecure_skip_verify"));
    assert!(json_res
        .converted_content
        .contains("Access-Control-Allow-Origin"));

    let back_to_caddy = service
        .convert_config_format(
            &json_res.converted_content,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            "http://127.0.0.1:2019",
            None,
        )
        .expect("convert complex json -> caddyfile");
    assert!(!back_to_caddy.used_offline_fallback);
    assert!(
        !back_to_caddy.has_lossy_blocks,
        "warnings: {:?}",
        back_to_caddy.warnings
    );
    assert!(back_to_caddy
        .converted_content
        .contains("127.0.0.1:3001 127.0.0.1:3002"));
    assert!(back_to_caddy
        .converted_content
        .contains("lb_policy round_robin"));
    assert!(back_to_caddy
        .converted_content
        .contains("tls_insecure_skip_verify"));
    assert!(back_to_caddy
        .converted_content
        .contains("file_server browse"));
    assert!(back_to_caddy.converted_content.contains("tls internal"));
}

#[test]
fn test_generator_custom_cert_normalizes_windows_backslashes() {
    let generator = CaddyConfigGenerator::new();
    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("test.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
        TlsMode::CustomCert,
        0,
    );
    route.status = RouteStatus::Active;
    let mut certs = HashMap::new();
    certs.insert(
        "test.localhost".to_string(),
        (
            r"C:\Users\Dev\AppData\Local\LocOps\certs\test.pem".to_string(),
            r"\\?\C:\Users\Dev\AppData\Local\LocOps\runtime-tls\id.key".to_string(),
        ),
    );

    let caddyfile = generator.generate_caddyfile_with_custom_certs(&[route], &[], &certs);
    assert!(caddyfile.contains(
        r#"tls "C:/Users/Dev/AppData/Local/LocOps/certs/test.pem" "C:/Users/Dev/AppData/Local/LocOps/runtime-tls/id.key""#
    ));
}

#[test]
fn test_generate_caddy_json_with_pem_and_redaction() {
    let mut r1 = Route::new(
        ProjectId::new(),
        DomainName::parse("a.test.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
        TlsMode::CustomCert,
        0,
    );
    r1.status = RouteStatus::Active;

    let mut r2 = Route::new(
        ProjectId::new(),
        DomainName::parse("b.test.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8081").unwrap(),
        TlsMode::CustomCert,
        0,
    );
    r2.status = RouteStatus::Active;

    let mut r_internal = Route::new(
        ProjectId::new(),
        DomainName::parse("c.internal.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8082").unwrap(),
        TlsMode::InternalCa,
        0,
    );
    r_internal.status = RouteStatus::Active;

    let pair = CustomTlsPemPair {
        cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
        key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET_KEY\n-----END PRIVATE KEY-----".to_string(),
    };
    let mut pems = HashMap::new();
    pems.insert("a.test.localhost".to_string(), pair.clone());
    pems.insert("b.test.localhost".to_string(), pair);

    let rendered = generate_caddy_json_with_pem(&[r2, r_internal, r1], &pems);
    let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid caddy json");
    let load_pem = parsed["apps"]["tls"]["certificates"]["load_pem"]
        .as_array()
        .expect("load_pem array");
    assert_eq!(
        load_pem.len(),
        1,
        "identical PEM pair should be deduplicated"
    );
    assert_eq!(
        load_pem[0]["key"].as_str().unwrap(),
        "-----BEGIN PRIVATE KEY-----\nSECRET_KEY\n-----END PRIVATE KEY-----"
    );
    let policies = parsed["apps"]["tls"]["automation"]["policies"]
        .as_array()
        .expect("automation policies");
    assert_eq!(
        policies[0]["subjects"].as_array().unwrap(),
        &[serde_json::json!("c.internal.localhost")]
    );

    let redacted = redact_caddy_json_secrets(&rendered);
    assert!(!redacted.contains("SECRET_KEY"));
    let redacted_val: serde_json::Value =
        serde_json::from_str(&redacted).expect("valid redacted json");
    assert_eq!(
        redacted_val["apps"]["tls"]["certificates"]["load_pem"][0]["key"]
            .as_str()
            .unwrap(),
        "[REDACTED]"
    );
    assert!(
        redacted_val["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
}

#[test]
fn test_service_apply_with_custom_cert_pems_uses_json_load_and_inspect_redacts() {
    let client = Arc::new(crate::caddy::admin_client::MockCaddyAdminClient::reachable(
        None,
    ));
    let service = CaddyConfigService::new(client.clone());

    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("custom.localhost").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8080").unwrap(),
        TlsMode::CustomCert,
        0,
    );
    route.status = RouteStatus::Active;

    let mut pems = HashMap::new();
    pems.insert(
        "custom.localhost".to_string(),
        CustomTlsPemPair {
            cert_pem: "CERT_PEM".to_string(),
            key_pem: "SUPER_SECRET_PEM_KEY".to_string(),
        },
    );

    let mut history = Vec::new();
    let mut active = GatewayConfigSnapshot {
        id: "snap-init".to_string(),
        timestamp_epoch_s: 0,
        routes: Vec::new(),
        config_hash: "init".to_string(),
        mode: GatewayManagementMode::LocOpsManaged,
    };

    let outcome = service
        .apply_with_custom_cert_pems(
            &[route],
            &[],
            &pems,
            DEFAULT_ADMIN_ENDPOINT,
            None,
            &mut history,
            &mut active,
        )
        .expect("apply_with_custom_cert_pems");
    assert!(outcome.applied);

    let loaded = client.get_loaded_configs();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].1, "application/json");
    assert!(loaded[0].0.contains("load_pem"));
    assert!(loaded[0].0.contains("SUPER_SECRET_PEM_KEY"));

    let inspect_client = Arc::new(crate::caddy::admin_client::MockCaddyAdminClient::reachable(
        Some(&loaded[0].0),
    ));
    let inspect_service = CaddyConfigService::new(inspect_client);
    let inspection = inspect_service
        .inspect(Some(DEFAULT_ADMIN_ENDPOINT), None)
        .expect("inspect active json");
    assert_eq!(inspection.format, CaddyConfigSourceFormat::Json);
    let raw = inspection.raw_content.expect("raw_content");
    assert!(!raw.contains("SUPER_SECRET_PEM_KEY"));
    assert!(raw.contains("[REDACTED]"));
    assert!(raw.contains("custom.localhost"));
}

#[test]
fn test_parse_caddyfile_extracts_reverse_proxy_headers_without_stray_braces_or_unmanaged_tls() {
    let parser = CaddyConfigParser::new();
    let caddyfile = "\
custom.localhost {
reverse_proxy 127.0.0.1:4000 {
    header_up Authorization \"Bearer SECRET_HEADER_TOKEN\"
    header_down X-Public \"visible\"
}
tls \"C:/certs/uuid-1.crt\" \"C:/runtime/uuid-1.key\"
}
";
    let (routes, preserved, diagnostics) = parser.parse_caddyfile(caddyfile);
    assert!(diagnostics.is_empty());
    assert!(
        preserved.is_empty(),
        "Managed headers/tls and braces must not leak into preserved_directives: {preserved:?}"
    );
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].tls_mode, TlsMode::CustomCert);
    assert_eq!(routes[0].custom_headers.len(), 2);
    assert_eq!(routes[0].custom_headers[0].name, "Authorization");
    assert_eq!(
        routes[0].custom_headers[0].value,
        "Bearer SECRET_HEADER_TOKEN"
    );
    assert_eq!(
        routes[0].custom_headers[0].direction,
        HeaderDirection::Request
    );
    assert_eq!(routes[0].custom_headers[1].name, "X-Public");
    assert_eq!(routes[0].custom_headers[1].value, "visible");
    assert_eq!(
        routes[0].custom_headers[1].direction,
        HeaderDirection::Response
    );
}

#[test]
fn test_parse_caddy_json_detects_tls_modes_and_redact_hides_http_headers() {
    let json_payload = serde_json::json!({
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "listen": [":80", ":443"],
                        "automatic_https": { "skip": ["plain.localhost"] },
                        "routes": [
                            {
                                "match": [{ "host": ["custom.localhost"] }],
                                "handle": [{
                                    "handler": "subroute",
                                    "routes": [{
                                        "handle": [{
                                            "handler": "reverse_proxy",
                                            "upstreams": [{ "dial": "127.0.0.1:3001" }],
                                            "headers": {
                                                "request": {
                                                    "set": {
                                                        "Authorization": ["Bearer JSON_SECRET"],
                                                        "X-App": ["public-tag"]
                                                    }
                                                }
                                            }
                                        }]
                                    }]
                                }]
                            },
                            {
                                "match": [{ "host": ["internal.localhost"] }],
                                "handle": [{
                                    "handler": "reverse_proxy",
                                    "upstreams": [{ "dial": "127.0.0.1:3002" }]
                                }]
                            },
                            {
                                "match": [{ "host": ["plain.localhost"] }],
                                "handle": [{
                                    "handler": "reverse_proxy",
                                    "upstreams": [{ "dial": "127.0.0.1:3003" }]
                                }]
                            }
                        ]
                    }
                }
            },
            "tls": {
                "certificates": {
                    "load_pem": [{
                        "certificate": "PUBLIC_CERT",
                        "key": "PRIVATE_KEY_SECRET"
                    }]
                },
                "automation": {
                    "policies": [{
                        "subjects": ["internal.localhost"],
                        "issuers": [{ "module": "internal" }]
                    }]
                }
            }
        }
    });

    let raw_json = serde_json::to_string_pretty(&json_payload).unwrap();
    let redacted = redact_caddy_json_secrets(&raw_json);
    assert!(!redacted.contains("PRIVATE_KEY_SECRET"));
    assert!(!redacted.contains("JSON_SECRET"));
    assert!(redacted.contains("public-tag"));

    let parser = CaddyConfigParser::new();
    let (routes, _, diags) = parser.parse_caddy_json(&redacted);
    assert!(diags.is_empty());
    assert_eq!(routes.len(), 3);
    let custom = routes
        .iter()
        .find(|r| r.domain.as_str() == "custom.localhost")
        .unwrap();
    let internal = routes
        .iter()
        .find(|r| r.domain.as_str() == "internal.localhost")
        .unwrap();
    let plain = routes
        .iter()
        .find(|r| r.domain.as_str() == "plain.localhost")
        .unwrap();
    assert_eq!(custom.tls_mode, TlsMode::CustomCert);
    assert_eq!(internal.tls_mode, TlsMode::InternalCa);
    assert_eq!(plain.tls_mode, TlsMode::Disabled);
    assert!(custom
        .custom_headers
        .iter()
        .any(|h| h.name == "Authorization" && h.value == "[REDACTED]"));
    assert!(custom
        .custom_headers
        .iter()
        .any(|h| h.name == "X-App" && h.value == "public-tag"));
}

#[test]
fn test_convert_custom_certs_dedup_uuid_hints_and_load_pem_warnings() {
    let admin = Arc::new(MockCaddyAdminClient::unreachable("offline"));
    let service = CaddyConfigService::new(admin);

    // 1. Two routes sharing one SAN cert -> Caddyfile->JSON offline deduplicates load_files
    let caddyfile = "\
a.local {
reverse_proxy 127.0.0.1:4001
tls \"C:/certs/uuid-shared.crt\" \"C:/runtime/uuid-shared.key\"
}
b.local {
reverse_proxy 127.0.0.1:4002
tls \"C:/certs/uuid-shared.crt\" \"C:/runtime/uuid-shared.key\"
}
";
    let to_json = service
        .convert_config_format(
            caddyfile,
            CaddyConfigSourceFormat::Caddyfile,
            CaddyConfigSourceFormat::Json,
            DEFAULT_ADMIN_ENDPOINT,
            None,
        )
        .expect("caddyfile -> json");
    let parsed: serde_json::Value = serde_json::from_str(&to_json.converted_content).unwrap();
    let load_files = parsed["apps"]["tls"]["certificates"]["load_files"]
        .as_array()
        .expect("load_files array");
    assert_eq!(
        load_files.len(),
        1,
        "duplicate cert+key pairs must deduplicate"
    );

    // 2. JSON with UUID load_files + domain_cert_hints reconstructs tls directives cleanly
    let mut hints = HashMap::new();
    hints.insert(
        "a.local".to_string(),
        (
            "C:/certs/uuid-shared.crt".to_string(),
            "C:/runtime/uuid-shared.key".to_string(),
        ),
    );
    hints.insert(
        "b.local".to_string(),
        (
            "C:/certs/uuid-shared.crt".to_string(),
            "C:/runtime/uuid-shared.key".to_string(),
        ),
    );
    let back = service
        .convert_config_format_with_cert_hints(
            &to_json.converted_content,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            DEFAULT_ADMIN_ENDPOINT,
            None,
            &hints,
        )
        .expect("json -> caddyfile with hints");
    assert!(!back.has_lossy_blocks, "warnings: {:?}", back.warnings);
    assert!(back
        .converted_content
        .contains(r#"tls "C:/certs/uuid-shared.crt" "C:/runtime/uuid-shared.key""#));

    // 3. Single HTTPS site + single load_files cert without hints uses 1-to-1 fallback
    let single_json = r#"{
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "listen": [":80", ":443"],
                        "routes": [{
                            "match": [{ "host": ["solo.local"] }],
                            "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "127.0.0.1:5000" }] }]
                        }]
                    }
                }
            },
            "tls": {
                "certificates": {
                    "load_files": [{ "certificate": "/certs/uuid-99.crt", "key": "/tls/uuid-99.key" }]
                }
            }
        }
    }"#;
    let single_caddy = service
        .convert_config_format(
            single_json,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            DEFAULT_ADMIN_ENDPOINT,
            None,
        )
        .expect("1-to-1 fallback");
    assert!(!single_caddy.has_lossy_blocks);
    assert!(single_caddy
        .converted_content
        .contains(r#"tls "/certs/uuid-99.crt" "/tls/uuid-99.key""#));

    // 4. load_pem without hints emits explicit lossy warning instead of silent drop
    let pem_json = r#"{
        "apps": {
            "http": {
                "servers": {
                    "locops": {
                        "listen": [":80", ":443"],
                        "routes": [{
                            "match": [{ "host": ["pem.local"] }],
                            "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "127.0.0.1:5000" }] }]
                        }]
                    }
                }
            },
            "tls": {
                "certificates": {
                    "load_pem": [{ "certificate": "PEM", "key": "[REDACTED]" }]
                }
            }
        }
    }"#;
    let pem_no_hints = service
        .convert_config_format(
            pem_json,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            DEFAULT_ADMIN_ENDPOINT,
            None,
        )
        .expect("load_pem without hints");
    assert!(pem_no_hints.has_lossy_blocks);
    assert!(!pem_no_hints.warnings.is_empty());

    let mut pem_hints = HashMap::new();
    pem_hints.insert(
        "pem.local".to_string(),
        (
            "C:/certs/pem-cert.crt".to_string(),
            "C:/tls/pem-cert.key".to_string(),
        ),
    );
    let pem_with_hints = service
        .convert_config_format_with_cert_hints(
            pem_json,
            CaddyConfigSourceFormat::Json,
            CaddyConfigSourceFormat::Caddyfile,
            DEFAULT_ADMIN_ENDPOINT,
            None,
            &pem_hints,
        )
        .expect("load_pem with hints");
    assert!(!pem_with_hints.has_lossy_blocks);
    assert!(pem_with_hints
        .converted_content
        .contains(r#"tls "C:/certs/pem-cert.crt" "C:/tls/pem-cert.key""#));
}

#[test]
fn test_validator_and_generator_reject_header_and_upstream_injection() {
    let project_id = ProjectId::new();
    let domain = DomainName::parse("inject-guard.localhost").unwrap();
    let target = UpstreamTarget::new("127.0.0.1", 8080).unwrap();

    let mut bad_route = Route::new(project_id, domain.clone(), target, TlsMode::InternalCa, 100);
    bad_route.custom_headers = vec![
        HeaderRule::new(
            "X-Bad",
            "val\n    respond \"injected\" 200",
            HeaderDirection::Request,
        ),
        HeaderRule::new("X-Safe", "clean-value", HeaderDirection::Request),
    ];

    let validator = CaddyConfigValidator::new();
    let outcome = validator
        .validate(&[bad_route.clone()], None)
        .expect("validate outcome");
    assert!(
        !outcome.is_valid,
        "injected header value must fail validation"
    );

    let generator = CaddyConfigGenerator::new();
    let rendered = generator.generate_caddyfile(&[bad_route], &[]);
    assert!(
        !rendered.contains("respond \"injected\""),
        "generator must never emit injected Caddyfile directives"
    );
    assert!(
        rendered.contains("header_up X-Safe \"clean-value\""),
        "safe header should still render cleanly"
    );
}

#[test]
fn test_preserves_non_default_active_admin_listen_on_reload() {
    let bare = "app.localhost {\n    reverse_proxy 127.0.0.1:3000\n}\n";
    let injected = ensure_caddyfile_preserves_admin_listen(bare, Some("127.0.0.1:2019"));
    assert!(injected.starts_with("{\n    admin 127.0.0.1:2019\n}\n\napp.localhost"));

    let with_global =
        "# header\n{\n    local_certs\n}\n\napp.localhost {\n    reverse_proxy 127.0.0.1:3000\n}\n";
    let merged = ensure_caddyfile_preserves_admin_listen(with_global, Some("127.0.0.1:2019"));
    assert!(merged.contains("{\n    admin 127.0.0.1:2019\n    local_certs\n}"));

    let with_explicit_admin =
        "{\n    admin localhost:2025\n}\n\napp.localhost {\n    respond 200\n}\n";
    assert_eq!(
        ensure_caddyfile_preserves_admin_listen(with_explicit_admin, Some("127.0.0.1:2019")),
        with_explicit_admin
    );

    let json_no_admin = r#"{"apps":{"http":{}}}"#;
    let json_out = ensure_json_preserves_admin_listen(json_no_admin, Some("127.0.0.1:2019"));
    let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["admin"]["listen"], "127.0.0.1:2019");

    // End-to-end check: live Caddy reporting 127.0.0.1:2019 causes CaddyConfigService::apply
    // to send `admin 127.0.0.1:2019` cleanly to POST /load.
    let mock_client = Arc::new(MockCaddyAdminClient::reachable(Some(
        r#"{"admin":{"listen":"127.0.0.1:2019"},"apps":{}}"#,
    )));
    let service = CaddyConfigService::new(mock_client.clone());
    let route = Route::new(
        ProjectId::new(),
        DomainName::parse("app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    let mut history = Vec::new();
    let mut active = GatewayConfigSnapshot {
        id: "snap-initial".to_string(),
        timestamp_epoch_s: 100,
        routes: Vec::new(),
        config_hash: "hash0".to_string(),
        mode: GatewayManagementMode::LocOpsManaged,
    };
    let outcome = service
        .apply(
            &[route],
            &[],
            DEFAULT_ADMIN_ENDPOINT,
            None,
            &mut history,
            &mut active,
        )
        .expect("apply ok");
    assert!(outcome.applied);
    let loaded = mock_client.get_loaded_configs();
    assert_eq!(loaded.len(), 1);
    assert!(
        loaded[0].0.contains("admin 127.0.0.1:2019"),
        "POST /load must preserve live non-default admin.listen: {}",
        loaded[0].0
    );
}

#[test]
fn test_admin_listen_policy_rejects_non_loopback_and_allows_loopback() {
    let mock_client = Arc::new(MockCaddyAdminClient::reachable(None));
    let service = CaddyConfigService::new(mock_client);

    for bad in [
        "0.0.0.0:2019",
        ":2019",
        "[::]:2019",
        "192.168.1.5:2019",
        "unix//tmp/c.sock",
    ] {
        let cf = format!("{{\n    admin {bad}\n}}\n\napp.localhost {{\n    respond 200\n}}\n");
        let json_cfg = format!(r#"{{"admin":{{"listen":"{bad}"}},"apps":{{"http":{{}}}}}}"#);

        assert!(
            service
                .apply_raw_config_payload(
                    &cf,
                    CaddyConfigSourceFormat::Caddyfile,
                    None,
                    DEFAULT_ADMIN_ENDPOINT
                )
                .is_err(),
            "Caddyfile admin {bad} must be rejected on raw apply"
        );
        assert!(
            service
                .apply_raw_config_payload(
                    &json_cfg,
                    CaddyConfigSourceFormat::Json,
                    None,
                    DEFAULT_ADMIN_ENDPOINT
                )
                .is_err(),
            "JSON admin {bad} must be rejected on raw apply"
        );

        let preview_cf = service
            .preview_import(&cf, CaddyConfigSourceFormat::Caddyfile)
            .unwrap();
        assert!(!preview_cf.validation.is_valid);

        let preview_json = service
            .preview_import(&json_cfg, CaddyConfigSourceFormat::Json)
            .unwrap();
        assert!(!preview_json.validation.is_valid);

        assert!(service
            .convert_config_format(
                &cf,
                CaddyConfigSourceFormat::Caddyfile,
                CaddyConfigSourceFormat::Json,
                DEFAULT_ADMIN_ENDPOINT,
                None
            )
            .is_err());
    }

    for ok in ["127.0.0.1:2019", "[::1]:2019", "localhost:2019"] {
        let cf = format!("{{\n    admin {ok}\n}}\n\napp.localhost {{\n    respond 200\n}}\n");
        let json_cfg = format!(r#"{{"admin":{{"listen":"{ok}"}},"apps":{{"http":{{}}}}}}"#);
        assert!(service
            .apply_raw_config_payload(
                &cf,
                CaddyConfigSourceFormat::Caddyfile,
                None,
                DEFAULT_ADMIN_ENDPOINT
            )
            .is_ok());
        assert!(service
            .apply_raw_config_payload(
                &json_cfg,
                CaddyConfigSourceFormat::Json,
                None,
                DEFAULT_ADMIN_ENDPOINT
            )
            .is_ok());
        assert!(
            service
                .preview_import(&cf, CaddyConfigSourceFormat::Caddyfile)
                .unwrap()
                .validation
                .is_valid
        );
    }

    let off_cf = "{\n    admin off\n}\n\napp.localhost {\n    respond 200\n}\n";
    assert!(service
        .apply_raw_config_payload(
            off_cf,
            CaddyConfigSourceFormat::Caddyfile,
            None,
            DEFAULT_ADMIN_ENDPOINT
        )
        .is_ok());
}

#[test]
fn test_private_temp_config_file_creates_and_cleans_up_on_drop() {
    let created_path = {
        let temp = PrivateTempConfigFile::create("locops-test", "caddyfile", b"secret-token")
            .expect("create private temp file");
        let path = temp.path().to_path_buf();
        assert!(path.exists());
        assert_eq!(std::fs::read(&path).unwrap(), b"secret-token");
        path
    };
    assert!(!created_path.exists());
}
