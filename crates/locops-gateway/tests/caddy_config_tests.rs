//! Integration tests for Caddy configuration parsing, lossless directive preservation,
//! dry-run validation, atomic apply, and verified rollback (LOC-0033).

use locops_core::domain::{
    CaddyConfigSourceFormat, DomainName, ProjectId, Route, RouteStatus, TlsMode, UpstreamTarget,
};
use locops_core::ports::GatewayProviderPort;
use locops_gateway::caddy::provider::CaddyGatewayProvider;

#[test]
fn test_caddyfile_import_preview_with_unknown_directives() {
    let provider = CaddyGatewayProvider::simulated();

    let external_caddyfile = r#"
        # Global settings
        {
            debug
            auto_https off
        }

        # First microservice
        api.company.local {
            reverse_proxy 127.0.0.1:3000
            tls internal
            header Strict-Transport-Security "max-age=31536000;"
            header X-Content-Type-Options "nosniff"
        }

        # Second service with compression
        web.company.local:8080 {
            reverse_proxy 127.0.0.1:5173
            encode zstd gzip
        }
    "#;

    let preview = provider
        .preview_import_config(external_caddyfile, CaddyConfigSourceFormat::Caddyfile)
        .expect("preview import");

    assert_eq!(preview.source_format, CaddyConfigSourceFormat::Caddyfile);
    assert_eq!(preview.total_routes_found, 2);
    assert_eq!(preview.imported_routes.len(), 2);
    assert!(preview.validation.is_valid);
    assert!(!preview.candidate_hash.is_empty());

    // Verify route 1
    assert_eq!(
        preview.imported_routes[0].domain.as_str(),
        "api.company.local"
    );
    assert_eq!(
        preview.imported_routes[0].target.address(),
        "127.0.0.1:3000"
    );
    assert_eq!(preview.imported_routes[0].tls_mode, TlsMode::InternalCa);

    // Verify route 2
    assert_eq!(
        preview.imported_routes[1].domain.as_str(),
        "web.company.local"
    );
    assert_eq!(
        preview.imported_routes[1].target.address(),
        "127.0.0.1:5173"
    );
    assert_eq!(preview.imported_routes[1].tls_mode, TlsMode::Auto);

    // Verify unknown directives are preserved losslessly!
    assert!(preview
        .preserved_directives
        .iter()
        .any(|d| d.contains("debug")));
    assert!(preview
        .preserved_directives
        .iter()
        .any(|d| d.contains("auto_https off")));
    assert!(preview
        .preserved_directives
        .iter()
        .any(|d| d.contains("Strict-Transport-Security")));
    assert!(preview
        .preserved_directives
        .iter()
        .any(|d| d.contains("encode zstd gzip")));

    // Atomically apply the preview
    let outcome = provider
        .apply_import_preview(&preview)
        .expect("apply preview");
    assert!(outcome.applied);
    assert_eq!(outcome.active_routes_count, 2);

    // Active status now reflects 2 routes
    let status = provider.inspect_status().expect("status");
    assert_eq!(status.active_routes_count, 2);
}

#[test]
fn test_caddy_json_import_preview() {
    let provider = CaddyGatewayProvider::simulated();

    let json_config = r#"{
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{"host": ["backend.local"]}],
                                "handle": [
                                    {
                                        "handler": "reverse_proxy",
                                        "upstreams": [{"dial": "127.0.0.1:9000"}]
                                    },
                                    {
                                        "handler": "headers",
                                        "response": {"set": {"X-Custom": ["val"]}}
                                    }
                                ]
                            }
                        ]
                    }
                }
            }
        }
    }"#;

    let preview = provider
        .preview_import_config(json_config, CaddyConfigSourceFormat::Json)
        .expect("preview json");

    assert_eq!(preview.total_routes_found, 1);
    assert_eq!(preview.imported_routes[0].domain.as_str(), "backend.local");
    assert_eq!(
        preview.imported_routes[0].target.address(),
        "127.0.0.1:9000"
    );

    // Non-reverse_proxy handler was preserved
    assert!(preview
        .preserved_directives
        .iter()
        .any(|d| d.contains("handler(headers)")));
}

#[test]
fn test_caddy_json_nested_subroutes_import() {
    let provider = CaddyGatewayProvider::simulated();

    // Standard Caddy adapted JSON format where routes are nested in subroute handlers
    let adapted_caddy_json = r#"{
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{"host": ["api.mycompany.local", "web.mycompany.local"]}],
                                "handle": [
                                    {
                                        "handler": "subroute",
                                        "routes": [
                                            {
                                                "handle": [
                                                    {
                                                        "handler": "reverse_proxy",
                                                        "upstreams": [{"dial": "127.0.0.1:4000"}]
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                }
            }
        }
    }"#;

    let preview = provider
        .preview_import_config(adapted_caddy_json, CaddyConfigSourceFormat::Json)
        .expect("preview subroutes json");

    assert_eq!(preview.total_routes_found, 2);
    let domains: Vec<String> = preview
        .imported_routes
        .iter()
        .map(|r| r.domain.to_string())
        .collect();
    assert!(domains.contains(&"api.mycompany.local".to_string()));
    assert!(domains.contains(&"web.mycompany.local".to_string()));
    assert_eq!(
        preview.imported_routes[0].target.address(),
        "127.0.0.1:4000"
    );

    // Applying does not fail or generate invalid Caddyfile directives
    let outcome = provider
        .apply_import_preview(&preview)
        .expect("apply subroutes preview");
    assert!(outcome.applied);
    assert_eq!(outcome.active_routes_count, 2);
}

#[test]
fn test_caddy_apply_and_rollback_lifecycle() {
    let provider = CaddyGatewayProvider::simulated();

    // 1. Initial snapshot has 0 routes
    let initial_snapshot = provider.inspect_active_config().expect("active snapshot");
    assert_eq!(initial_snapshot.routes.len(), 0);

    let mut route = Route::new(
        ProjectId::new(),
        DomainName::parse("staging.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:8000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    route.status = RouteStatus::Active;

    // 2. Apply 1 candidate route
    let apply_res = provider
        .apply_candidate(std::slice::from_ref(&route))
        .expect("apply");
    assert!(apply_res.applied);
    assert_eq!(apply_res.active_routes_count, 1);
    let snap1_id = apply_res.snapshot_id.expect("snap id");

    let updated_config = provider.inspect_active_config().expect("updated config");
    assert_eq!(updated_config.id, snap1_id);
    assert_eq!(updated_config.routes.len(), 1);

    // 3. Rollback to initial snapshot
    let rollback_res = provider.rollback(None).expect("rollback");
    assert!(rollback_res.restored);
    assert_eq!(rollback_res.restored_snapshot_id, initial_snapshot.id);
    assert_eq!(rollback_res.restored_routes_count, 0);

    let restored_config = provider.inspect_active_config().expect("restored config");
    assert_eq!(restored_config.routes.len(), 0);
}

#[test]
fn test_dry_run_validation_rejects_duplicate_domain_and_zero_port() {
    let provider = CaddyGatewayProvider::simulated();

    let mut valid_route = Route::new(
        ProjectId::new(),
        DomainName::parse("unique.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:3000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    valid_route.status = RouteStatus::Active;

    let val_ok = provider
        .validate_candidate(std::slice::from_ref(&valid_route))
        .expect("validate");
    assert!(val_ok.is_valid);
    assert!(val_ok.diagnostics.is_empty());

    // Duplicate domain candidate
    let mut duplicate_route = Route::new(
        ProjectId::new(),
        DomainName::parse("unique.local").unwrap(),
        UpstreamTarget::parse("127.0.0.1:4000").unwrap(),
        TlsMode::InternalCa,
        1000,
    );
    duplicate_route.status = RouteStatus::Active;

    let val_dup = provider
        .validate_candidate(&[valid_route.clone(), duplicate_route])
        .expect("validate");
    assert!(!val_dup.is_valid);
    assert!(val_dup.diagnostics[0].contains("Duplicate domain"));

    // Zero-port candidate (e.g., deserialized legacy/corrupt route)
    let mut zero_port_json = serde_json::to_value(valid_route).unwrap();
    zero_port_json["target"]["port"] = serde_json::json!(0);
    let zero_port_route: Route = serde_json::from_value(zero_port_json).unwrap();
    let val_zero = provider
        .validate_candidate(&[zero_port_route])
        .expect("validate zero port");
    assert!(!val_zero.is_valid);
    assert!(val_zero.diagnostics.iter().any(|d| d.contains("port 0")));
}
