use locops_core::domain::app_error::AppError;
use locops_core::domain::models::{Project, ProjectId};
use locops_core::ports::ProjectRepositoryPort;
use locops_storage::SqliteStorage;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Storage metadata information returned to UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageInfo {
    pub db_path: String,
    pub schema_version: usize,
    pub projects_count: usize,
    pub routes_count: usize,
}

pub(crate) fn handle_get_stats(storage: &SqliteStorage) -> Result<StorageInfo, AppError> {
    let stats = storage.stats()?;
    Ok(StorageInfo {
        db_path: storage.database_path().unwrap_or(":memory:").to_string(),
        schema_version: stats.schema_version,
        projects_count: stats.projects_count,
        routes_count: stats.routes_count,
    })
}

pub(crate) fn handle_list_projects(storage: &SqliteStorage) -> Result<Vec<Project>, AppError> {
    let repo = storage.project_repository();
    repo.list_projects().map_err(Into::into)
}

pub(crate) fn handle_create_project(
    storage: &SqliteStorage,
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
) -> Result<Project, AppError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let project = Project::new_with_appearance(
        &name,
        root_path,
        icon.as_deref(),
        icon_color.as_deref(),
        now,
    )?;
    let repo = storage.project_repository();
    repo.save_project(&project)?;
    tracing::info!(
        project_id = %project.id,
        project_name = %project.name,
        project_icon = %project.icon,
        project_icon_color = %project.icon_color,
        "Created new project"
    );
    Ok(project)
}

pub(crate) fn handle_update_project(
    storage: &SqliteStorage,
    id: &str,
    name: String,
    root_path: Option<String>,
    icon: Option<String>,
    icon_color: Option<String>,
) -> Result<Project, AppError> {
    let project_id = ProjectId::parse(id)?;
    let repo = std::sync::Arc::new(storage.project_repository());
    let service = locops_core::application::ProjectService::new(repo);
    let updated = service.update_project(
        &project_id,
        &name,
        root_path,
        icon.as_deref(),
        icon_color.as_deref(),
    )?;
    tracing::info!(
        project_id = %updated.id,
        project_name = %updated.name,
        project_icon = %updated.icon,
        project_icon_color = %updated.icon_color,
        "Updated project"
    );
    Ok(updated)
}

pub(crate) fn handle_delete_project(storage: &SqliteStorage, id: &str) -> Result<bool, AppError> {
    let project_id = ProjectId::parse(id)?;
    let repo = storage.project_repository();
    let deleted = repo.delete_project(&project_id)?;
    tracing::info!(project_id = %id, deleted = %deleted, "Deleted project");
    Ok(deleted)
}

pub(crate) fn handle_reorder_projects(
    storage: &SqliteStorage,
    ordered_ids: Vec<String>,
) -> Result<Vec<Project>, AppError> {
    let parsed_ids = ordered_ids
        .iter()
        .map(|raw| ProjectId::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let repo = std::sync::Arc::new(storage.project_repository());
    let service = locops_core::application::ProjectService::new(repo);
    let updated = service.reorder_projects(&parsed_ids)?;
    tracing::info!(count = updated.len(), "Reordered projects");
    Ok(updated)
}
