//! Reusable generic contract test suite validating any GatewayProviderPort implementation.
#![allow(clippy::unwrap_used)]

use locops_core::domain::{DomainName, ProjectId, Route, TlsMode, UpstreamTarget};
use locops_core::ports::GatewayProviderPort;

/// Executes the full specification contract test suite against a GatewayProviderPort instance.
pub fn run_gateway_provider_contract_tests<P: GatewayProviderPort>(provider: &P) {
    verify_provider_info(provider);
    verify_capabilities(provider);
    verify_status_inspection(provider);
    verify_candidate_validation(provider);
    verify_apply_and_rollback_lifecycle(provider);
    verify_diagnostics_collection(provider);
}

fn verify_provider_info<P: GatewayProviderPort>(provider: &P) {
    let info = provider.info();
    assert!(
        !info.name.trim().is_empty(),
        "provider name cannot be empty"
    );
    assert_eq!(provider.provider_name(), info.name);
}

fn verify_capabilities<P: GatewayProviderPort>(provider: &P) {
    let caps = provider.capabilities();
    assert!(
        !caps.supported_management_modes.is_empty(),
        "provider must declare at least one supported management mode"
    );
}

fn verify_status_inspection<P: GatewayProviderPort>(provider: &P) {
    let status = provider
        .inspect_status()
        .expect("status query should succeed");
    assert!(
        status.is_installed,
        "contract test expects provider to report installed"
    );
    assert!(
        !status.listening_ports.is_empty(),
        "provider should report at least one listening port"
    );
}

fn verify_candidate_validation<P: GatewayProviderPort>(provider: &P) {
    let project_id = ProjectId::new();
    let route1 = Route::new(
        project_id,
        DomainName::parse("app.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );
    let route2 = Route::new(
        project_id,
        DomainName::parse("api.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    // 1. Valid routes should pass dry-run
    let valid_outcome = provider
        .validate_candidate(&[route1.clone(), route2.clone()])
        .expect("validation call should succeed");
    assert!(
        valid_outcome.is_valid,
        "distinct routes should pass validation"
    );
    assert!(valid_outcome.diagnostics.is_empty());

    // 2. Duplicate domain names should fail validation
    let duplicate_route = Route::new(
        project_id,
        DomainName::parse("app.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
        TlsMode::Disabled,
        1700000000,
    );
    let invalid_outcome = provider
        .validate_candidate(&[route1, duplicate_route])
        .expect("validation call should complete");
    assert!(
        !invalid_outcome.is_valid,
        "domain collision must fail validation"
    );
    assert!(!invalid_outcome.diagnostics.is_empty());
}

fn verify_apply_and_rollback_lifecycle<P: GatewayProviderPort>(provider: &P) {
    let project_id = ProjectId::new();
    let initial_config = provider
        .inspect_active_config()
        .expect("read active config");
    let initial_snapshot_id = initial_config.id;

    let route_a = Route::new(
        project_id,
        DomainName::parse("site-a.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 5001).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );
    let route_b = Route::new(
        project_id,
        DomainName::parse("site-b.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 5002).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    // Step 1: Apply Candidate 1 (Route A)
    let apply_1 = provider
        .apply_candidate(std::slice::from_ref(&route_a))
        .expect("apply candidate 1");
    assert!(apply_1.applied);
    assert_eq!(apply_1.active_routes_count, 1);
    let snap_1_id = apply_1.snapshot_id.expect("snapshot id must be generated");

    let status_after_1 = provider.inspect_status().expect("status query");
    assert_eq!(status_after_1.active_routes_count, 1);
    assert_eq!(status_after_1.active_snapshot_id, Some(snap_1_id.clone()));

    // Step 2: Apply Candidate 2 (Route A + Route B)
    let apply_2 = provider
        .apply_candidate(&[route_a.clone(), route_b.clone()])
        .expect("apply candidate 2");
    assert!(apply_2.applied);
    assert_eq!(apply_2.active_routes_count, 2);
    let snap_2_id = apply_2.snapshot_id.expect("snapshot id must be generated");

    let status_after_2 = provider.inspect_status().expect("status query");
    assert_eq!(status_after_2.active_routes_count, 2);
    assert_eq!(status_after_2.active_snapshot_id, Some(snap_2_id));

    // Step 3: Rollback to previous state (restoring Snapshot 1 with 1 route)
    let rollback_1 = provider.rollback(None).expect("rollback to previous");
    assert!(rollback_1.restored);
    assert_eq!(rollback_1.restored_snapshot_id, snap_1_id);
    assert_eq!(rollback_1.restored_routes_count, 1);

    let status_after_rollback_1 = provider.inspect_status().expect("status query");
    assert_eq!(status_after_rollback_1.active_routes_count, 1);
    assert_eq!(status_after_rollback_1.active_snapshot_id, Some(snap_1_id));

    // Step 4: Rollback again (restoring genesis snapshot)
    let rollback_2 = provider.rollback(None).expect("rollback to genesis");
    assert!(rollback_2.restored);
    assert_eq!(rollback_2.restored_snapshot_id, initial_snapshot_id);
    assert_eq!(rollback_2.restored_routes_count, 0);

    let status_after_rollback_2 = provider.inspect_status().expect("status query");
    assert_eq!(status_after_rollback_2.active_routes_count, 0);
}

fn verify_diagnostics_collection<P: GatewayProviderPort>(provider: &P) {
    let diag = provider
        .collect_diagnostics()
        .expect("diagnostics collection should succeed");
    assert!(!diag.diagnostics_summary.is_empty());
    assert!(diag.collected_at_epoch_s > 0);
}
