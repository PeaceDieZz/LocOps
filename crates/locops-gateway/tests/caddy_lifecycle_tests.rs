//! Integration tests for Caddy lifecycle coordination via privileged helper.

use locops_core::application::in_memory::InMemoryPrivilegedHelperAdapter;
use locops_core::domain::helper::{PrivilegedOperation, ServiceAction};
use locops_gateway::caddy::lifecycle::CaddyLifecycleService;
use locops_gateway::caddy::provider::CaddyGatewayProvider;

#[test]
fn test_lifecycle_service_execution_flow() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    let service = CaddyLifecycleService::new();

    // 1. Start action
    let start_outcome = service
        .start(&helper, Some("caddy"))
        .expect("start outcome");
    assert_eq!(start_outcome.action, ServiceAction::Start);
    assert_eq!(start_outcome.service_name, "caddy");

    // 2. Restart action
    let restart_outcome = service
        .restart(&helper, Some("caddy"))
        .expect("restart outcome");
    assert_eq!(restart_outcome.action, ServiceAction::Restart);
    assert_eq!(restart_outcome.service_name, "caddy");

    // 3. Stop action
    let stop_outcome = service.stop(&helper, Some("caddy")).expect("stop outcome");
    assert_eq!(stop_outcome.action, ServiceAction::Stop);
    assert_eq!(stop_outcome.service_name, "caddy");

    // 4. Enable / Disable
    let enable_outcome = service
        .enable(&helper, Some("caddy"))
        .expect("enable outcome");
    assert_eq!(enable_outcome.action, ServiceAction::Enable);

    let disable_outcome = service
        .disable(&helper, Some("caddy"))
        .expect("disable outcome");
    assert_eq!(disable_outcome.action, ServiceAction::Disable);
}

#[test]
fn test_lifecycle_handles_unallowlisted_service() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    let service = CaddyLifecycleService::new();

    let err = service
        .start(&helper, Some("unauthorized_svc"))
        .unwrap_err();
    assert!(err.message.contains("not allowlisted"));
}

#[test]
fn test_lifecycle_handles_simulated_helper_denial() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    helper.set_default_success(false);

    let service = CaddyLifecycleService::new();
    let outcome = service.start(&helper, Some("caddy")).expect("outcome");
    assert!(!outcome.success);
    assert!(outcome
        .message
        .contains("Simulated in-memory helper execution error"));
}

#[test]
fn test_provider_lifecycle_delegation() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    let provider = CaddyGatewayProvider::simulated();

    let start_res = provider
        .start_service(&helper, Some("caddy"))
        .expect("start");
    assert_eq!(start_res.action, ServiceAction::Start);

    let assessment = provider.assess_lifecycle(Some(&helper));
    assert!(!assessment.recommended_action.is_empty());
}

#[test]
fn test_lifecycle_install_uninstall_and_remove_bundled_files() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    let provider = CaddyGatewayProvider::simulated();

    let install_outcome = provider
        .install_bundled_service(&helper, true)
        .expect("install outcome");
    assert_eq!(install_outcome.action, ServiceAction::Install);
    assert_eq!(install_outcome.service_name, "locops-caddy");

    let uninstall_outcome = provider
        .uninstall_service(&helper, Some("locops-caddy"))
        .expect("uninstall outcome");
    assert_eq!(uninstall_outcome.action, ServiceAction::Uninstall);
    assert!(uninstall_outcome.success);
    assert_eq!(uninstall_outcome.service_name, "locops-caddy");

    let unallowlisted = provider.uninstall_service(&helper, Some("rogue-service"));
    assert!(unallowlisted.is_err());

    let removed = provider
        .remove_bundled_files(&helper)
        .expect("remove bundled files");
    assert!(removed);

    let requests = helper.recorded_requests();
    assert!(requests.iter().any(|r| matches!(
        r.operation,
        PrivilegedOperation::ProvisionBundledCaddy { auto_start: true }
    )));
    assert!(requests.iter().any(|r| matches!(
        &r.operation,
        PrivilegedOperation::ServiceUninstall { service_name } if service_name == "locops-caddy"
    )));
    assert!(requests
        .iter()
        .any(|r| matches!(r.operation, PrivilegedOperation::RemoveManagedCaddyFiles)));
}
