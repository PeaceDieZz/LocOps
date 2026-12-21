use std::sync::Arc;

use locops_core::application::{
    InMemoryProjectRepository, InMemoryRouteRepository, MockGatewayProvider, ProjectService,
    RegisterRouteCommand, RouteService,
};
use locops_core::domain::{DomainError, ProjectId, RouteStatus, TlsMode};

#[test]
fn test_project_service_lifecycle() {
    let repo = Arc::new(InMemoryProjectRepository::new());
    let service = ProjectService::new(repo);

    let project = service
        .create_project("Project Alpha", Some("/path/to/project".into()), 1700000000)
        .expect("should create project");

    assert_eq!(project.name, "Project Alpha");

    // Retrieve by ID
    let found = service
        .get_project(&project.id)
        .expect("should query")
        .expect("should find project");
    assert_eq!(found.id, project.id);

    // List
    let list = service.list_projects().expect("should list");
    assert_eq!(list.len(), 1);

    // Delete
    let deleted = service.delete_project(&project.id).expect("should delete");
    assert!(deleted);
    assert_eq!(service.list_projects().unwrap().len(), 0);
}

#[test]
fn test_route_service_registration_success() {
    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let gateway = Arc::new(MockGatewayProvider::new());

    let project_service = ProjectService::new(Arc::clone(&project_repo));
    let route_service = RouteService::new(
        Arc::clone(&route_repo),
        Arc::clone(&project_repo),
        Arc::clone(&gateway),
    );

    let project = project_service
        .create_project("Demo", None, 1700000000)
        .unwrap();

    let cmd = RegisterRouteCommand::new(
        project.id,
        "demo.localdev.me",
        "localhost",
        8080,
        TlsMode::InternalCa,
    );

    let route = route_service
        .register_route(cmd, 1700000000)
        .expect("should register route");

    assert_eq!(route.domain.as_str(), "demo.localdev.me");
    assert_eq!(route.target.address(), "127.0.0.1:8080");
    assert_eq!(route.status, RouteStatus::Active);

    // Ensure route is persisted
    let routes = route_service
        .list_routes_for_project(&project.id)
        .expect("should list routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].id, route.id);
}

#[test]
fn test_route_service_rejects_missing_project() {
    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let gateway = Arc::new(MockGatewayProvider::new());

    let route_service = RouteService::new(route_repo, project_repo, gateway);

    let cmd = RegisterRouteCommand::new(
        ProjectId::new(), // Not registered
        "missing.test",
        "127.0.0.1",
        3000,
        TlsMode::Disabled,
    );

    let result = route_service.register_route(cmd, 1700000000);
    assert!(matches!(result, Err(DomainError::ProjectNotFound(_))));
}

#[test]
fn test_route_service_detects_domain_collision() {
    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let gateway = Arc::new(MockGatewayProvider::new());

    let project_service = ProjectService::new(Arc::clone(&project_repo));
    let route_service = RouteService::new(
        Arc::clone(&route_repo),
        Arc::clone(&project_repo),
        Arc::clone(&gateway),
    );

    let project = project_service
        .create_project("Web", None, 1700000000)
        .unwrap();

    let cmd1 = RegisterRouteCommand::new(
        project.id,
        "app.test",
        "127.0.0.1",
        3000,
        TlsMode::InternalCa,
    );

    route_service
        .register_route(cmd1, 1700000000)
        .expect("first route should succeed");

    // Attempt to register same domain
    let cmd2 = RegisterRouteCommand::new(
        project.id,
        "app.test",
        "127.0.0.1",
        4000,
        TlsMode::InternalCa,
    );

    let result = route_service.register_route(cmd2, 1700000000);
    assert!(
        matches!(result, Err(DomainError::RouteConflict(_))),
        "duplicate domain must return RouteConflict"
    );
}

#[test]
fn test_route_service_gateway_validation_failure() {
    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let mut mock_gateway = MockGatewayProvider::new();
    mock_gateway.should_fail_validation = true;
    mock_gateway.validation_diagnostics = vec!["invalid port allocation".to_string()];
    let gateway = Arc::new(mock_gateway);

    let project_service = ProjectService::new(Arc::clone(&project_repo));
    let route_service = RouteService::new(route_repo, project_repo, gateway);

    let project = project_service
        .create_project("P", None, 1700000000)
        .unwrap();

    let cmd = RegisterRouteCommand::new(
        project.id,
        "valid.test",
        "127.0.0.1",
        3000,
        TlsMode::InternalCa,
    );

    let result = route_service.register_route(cmd, 1700000000);
    assert!(matches!(result, Err(DomainError::Validation(_))));
}

#[test]
fn test_route_service_delete_route_updates_gateway() {
    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let gateway = Arc::new(MockGatewayProvider::new());

    let project_service = ProjectService::new(Arc::clone(&project_repo));
    let route_service = RouteService::new(
        Arc::clone(&route_repo),
        Arc::clone(&project_repo),
        Arc::clone(&gateway),
    );

    let project = project_service
        .create_project("P", None, 1700000000)
        .unwrap();

    let cmd = RegisterRouteCommand::new(
        project.id,
        "delete-me.test",
        "127.0.0.1",
        3000,
        TlsMode::InternalCa,
    );

    let route = route_service.register_route(cmd, 1700000000).unwrap();
    assert_eq!(route_service.list_all_routes().unwrap().len(), 1);

    let deleted = route_service.delete_route(&route.id).unwrap();
    assert!(deleted);
    assert_eq!(route_service.list_all_routes().unwrap().len(), 0);
}

#[test]
fn test_route_service_update_and_toggle_status() {
    use locops_core::application::UpdateRouteCommand;
    use locops_core::domain::{HeaderDirection, HeaderRule};

    let project_repo = Arc::new(InMemoryProjectRepository::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());
    let gateway = Arc::new(MockGatewayProvider::new());

    let project_service = ProjectService::new(Arc::clone(&project_repo));
    let route_service = RouteService::new(
        Arc::clone(&route_repo),
        Arc::clone(&project_repo),
        Arc::clone(&gateway),
    );

    let project = project_service
        .create_project("TestProj", None, 1700000000)
        .unwrap();

    let cmd = RegisterRouteCommand::new(
        project.id,
        "initial.test",
        "127.0.0.1",
        3000,
        TlsMode::InternalCa,
    );

    let route = route_service.register_route(cmd, 1700000000).unwrap();
    assert_eq!(route.domain.as_str(), "initial.test");
    assert!(route.websocket_support);

    // Update route with custom headers and new upstream
    let update_cmd = UpdateRouteCommand {
        id: route.id,
        project_id: Some(project.id),
        domain: "updated.test".to_string(),
        target_host: "127.0.0.1".to_string(),
        target_port: 4000,
        tls_mode: TlsMode::Disabled,
        websocket_support: true,
        custom_headers: vec![HeaderRule::new(
            "X-Custom-Header",
            "CustomVal",
            HeaderDirection::Request,
        )],
        auto_apply: true,
    };

    let updated = route_service.update_route(update_cmd, 1700000001).unwrap();
    assert_eq!(updated.domain.as_str(), "updated.test");
    assert_eq!(updated.target.port(), 4000);
    assert_eq!(updated.custom_headers.len(), 1);

    // Toggle status to Inactive
    let toggled = route_service
        .toggle_route_status(&route.id, false, true)
        .unwrap();
    assert_eq!(toggled.status, RouteStatus::Inactive);

    // Toggle back to Active
    let re_enabled = route_service
        .toggle_route_status(&route.id, true, true)
        .unwrap();
    assert_eq!(re_enabled.status, RouteStatus::Active);
}
