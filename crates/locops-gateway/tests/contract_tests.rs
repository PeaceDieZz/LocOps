use locops_core::domain::{
    DomainName, GatewayCapabilities, GatewayManagementMode, ProjectId, Route, TlsMode,
    UpstreamTarget,
};
use locops_core::ports::GatewayProviderPort;
use locops_gateway::contract_tests::run_gateway_provider_contract_tests;
use locops_gateway::InMemoryGatewayProvider;

#[test]
fn test_in_memory_provider_satisfies_contract_specification() {
    let provider = InMemoryGatewayProvider::new();
    run_gateway_provider_contract_tests(&provider);
}

#[test]
fn test_in_memory_provider_handles_injected_validation_error() {
    let provider = InMemoryGatewayProvider::new();
    provider.set_injected_validation_error(Some("injected syntax failure".to_string()));

    let project_id = ProjectId::new();
    let route = Route::new(
        project_id,
        DomainName::parse("fail.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    let outcome = provider
        .validate_candidate(&[route])
        .expect("validate should complete");
    assert!(!outcome.is_valid);
    assert!(outcome.diagnostics[0].contains("injected syntax failure"));
}

#[test]
fn test_in_memory_provider_handles_injected_apply_error() {
    let provider = InMemoryGatewayProvider::new();
    provider.set_injected_apply_error(Some("admin api connection refused".to_string()));

    let project_id = ProjectId::new();
    let route = Route::new(
        project_id,
        DomainName::parse("ok.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    let outcome = provider
        .apply_candidate(&[route])
        .expect("apply should complete");
    assert!(!outcome.applied);
    assert!(outcome.message.contains("admin api connection refused"));
}

#[test]
fn test_in_memory_provider_explicit_snapshot_rollback() {
    let provider = InMemoryGatewayProvider::new();
    let project_id = ProjectId::new();

    let r1 = Route::new(
        project_id,
        DomainName::parse("s1.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3001).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );
    let r2 = Route::new(
        project_id,
        DomainName::parse("s2.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3002).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    let a1 = provider
        .apply_candidate(std::slice::from_ref(&r1))
        .expect("apply 1");
    let snap_1 = a1.snapshot_id.unwrap();

    let _a2 = provider
        .apply_candidate(&[r1.clone(), r2.clone()])
        .expect("apply 2");

    // Explicit rollback targeting snap_1
    let rb = provider
        .rollback(Some(&snap_1))
        .expect("rollback to snap 1");
    assert!(rb.restored);
    assert_eq!(rb.restored_snapshot_id, snap_1);
    assert_eq!(rb.restored_routes_count, 1);

    // Rollback to nonexistent snapshot should fail safely
    let rb_invalid = provider
        .rollback(Some("non-existent-snap"))
        .expect("rollback invalid");
    assert!(!rb_invalid.restored);
    assert!(rb_invalid.message.contains("not found"));
}

#[test]
fn test_in_memory_provider_custom_capabilities_override() {
    let custom_caps = GatewayCapabilities {
        zero_downtime_reload: false,
        dry_run_validation: true,
        dynamic_api: false,
        tls_automatic: false,
        tls_custom_cert: false,
        tls_internal_ca: false,
        websocket: false,
        http3: false,
        active_config_inspection: false,
        native_config_export: true,
        metrics: false,
        supported_management_modes: vec![GatewayManagementMode::ExternallyManaged],
    };

    let provider = InMemoryGatewayProvider::new().with_capabilities(custom_caps.clone());
    assert_eq!(provider.capabilities(), custom_caps);
}
