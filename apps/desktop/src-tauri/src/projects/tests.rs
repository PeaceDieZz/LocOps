use super::handlers::{
    handle_create_project, handle_delete_project, handle_get_stats, handle_list_projects,
    handle_reorder_projects, handle_update_project,
};
use locops_core::domain::app_error::ErrorCode;
use locops_storage::SqliteStorage;

#[test]
fn test_storage_command_handlers() {
    let storage = SqliteStorage::open_in_memory().expect("in-memory db open failed");

    // Initial stats
    let stats = handle_get_stats(&storage).expect("get_stats failed");
    assert_eq!(stats.schema_version, locops_storage::CURRENT_SCHEMA_VERSION);
    assert_eq!(stats.projects_count, 0);
    assert_eq!(stats.routes_count, 0);

    // Create project
    let project = handle_create_project(
        &storage,
        "LocOps Core Web".to_string(),
        Some("/var/www/test".to_string()),
        Some("server".to_string()),
        Some("emerald".to_string()),
    )
    .expect("create_project failed");
    assert_eq!(project.name, "LocOps Core Web");
    assert_eq!(project.icon, "server");
    assert_eq!(project.icon_color, "emerald");

    // Update project
    let updated = handle_update_project(
        &storage,
        &project.id.to_string(),
        "LocOps API".to_string(),
        None,
        Some("rocket".to_string()),
        Some("#7c3aed".to_string()),
    )
    .expect("update_project failed");
    assert_eq!(updated.name, "LocOps API");
    assert_eq!(updated.root_path, None);
    assert_eq!(updated.icon, "rocket");
    assert_eq!(updated.icon_color, "#7c3aed");

    // List projects
    let projects = handle_list_projects(&storage).expect("list_projects failed");
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "LocOps API");
    assert_eq!(projects[0].icon, "rocket");
    assert_eq!(projects[0].icon_color, "#7c3aed");

    // Stats reflect new project
    let stats = handle_get_stats(&storage).expect("get_stats failed");
    assert_eq!(stats.projects_count, 1);

    // Delete project
    let deleted =
        handle_delete_project(&storage, &project.id.to_string()).expect("delete_project failed");
    assert!(deleted);

    let projects_after = handle_list_projects(&storage).expect("list_projects failed");
    assert!(projects_after.is_empty());

    // Error handling test: invalid UUID returns AppError with ValidationFailed
    let bad_del = handle_delete_project(&storage, "not-a-valid-uuid");
    assert!(bad_del.is_err());
    let err = bad_del.unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
}

#[test]
fn test_handle_reorder_projects_persists_order() {
    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let a = handle_create_project(&storage, "A".to_string(), None, None, None).expect("A");
    let b = handle_create_project(&storage, "B".to_string(), None, None, None).expect("B");
    let c = handle_create_project(&storage, "C".to_string(), None, None, None).expect("C");

    let reordered = handle_reorder_projects(
        &storage,
        vec![c.id.to_string(), a.id.to_string(), b.id.to_string()],
    )
    .expect("reorder");
    assert_eq!(
        reordered.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![c.id, a.id, b.id]
    );

    let listed = handle_list_projects(&storage).expect("list after reorder");
    assert_eq!(
        listed.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![c.id, a.id, b.id]
    );
}
