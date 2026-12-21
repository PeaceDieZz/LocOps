//! SQLite implementation of ProjectRepositoryPort.

use rusqlite::{params, Connection, OptionalExtension};
use std::sync::{Arc, Mutex};

use locops_core::domain::errors::DomainError;
use locops_core::domain::models::{Project, ProjectId};
use locops_core::ports::ProjectRepositoryPort;

/// SQLite-backed implementation of `ProjectRepositoryPort`.
#[derive(Clone)]
pub struct SqliteProjectRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteProjectRepository {
    /// Creates a new `SqliteProjectRepository` backed by a shared SQLite connection.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }
}

impl ProjectRepositoryPort for SqliteProjectRepository {
    fn save_project(&self, project: &Project) -> Result<(), DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        conn.execute(
            r#"
            INSERT INTO projects (id, name, root_path, icon, icon_color, created_at_epoch_s, sort_order)
            VALUES (
                ?1,
                ?2,
                ?3,
                ?4,
                ?5,
                ?6,
                CASE WHEN ?7 > 0 THEN ?7 ELSE COALESCE((SELECT MAX(sort_order) + 1 FROM projects), 0) END
            )
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                root_path = excluded.root_path,
                icon = excluded.icon,
                icon_color = excluded.icon_color;
            "#,
            params![
                project.id.to_string(),
                project.name,
                project.root_path,
                project.icon,
                project.icon_color,
                project.created_at_epoch_s as i64,
                project.sort_order
            ],
        )
        .map_err(|e| DomainError::Repository(format!("Failed to save project: {e}")))?;

        Ok(())
    }

    fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare(
                "SELECT id, name, root_path, icon, icon_color, sort_order, created_at_epoch_s FROM projects WHERE id = ?1;",
            )
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

        let id_str = id.to_string();
        let project_opt = stmt
            .query_row(params![id_str], |row| {
                let id_raw: String = row.get(0)?;
                let name: String = row.get(1)?;
                let root_path: Option<String> = row.get(2)?;
                let icon: String = row.get(3)?;
                let icon_color: String = row.get(4)?;
                let sort_order: i64 = row.get(5)?;
                let created_at: i64 = row.get(6)?;
                Ok((
                    id_raw, name, root_path, icon, icon_color, sort_order, created_at,
                ))
            })
            .optional()
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        match project_opt {
            Some((id_raw, name, root_path, icon, icon_color, sort_order, created_at)) => {
                let proj_id = ProjectId::parse(&id_raw)?;
                Ok(Some(Project {
                    id: proj_id,
                    name,
                    root_path,
                    icon,
                    icon_color,
                    sort_order,
                    created_at_epoch_s: created_at as u64,
                }))
            }
            None => Ok(None),
        }
    }

    fn list_projects(&self) -> Result<Vec<Project>, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let mut stmt = conn
            .prepare("SELECT id, name, root_path, icon, icon_color, sort_order, created_at_epoch_s FROM projects ORDER BY sort_order ASC, created_at_epoch_s ASC;")
            .map_err(|e| DomainError::Repository(format!("Failed to prepare query: {e}")))?;

        let rows = stmt
            .query_map([], |row| {
                let id_raw: String = row.get(0)?;
                let name: String = row.get(1)?;
                let root_path: Option<String> = row.get(2)?;
                let icon: String = row.get(3)?;
                let icon_color: String = row.get(4)?;
                let sort_order: i64 = row.get(5)?;
                let created_at: i64 = row.get(6)?;
                Ok((
                    id_raw, name, root_path, icon, icon_color, sort_order, created_at,
                ))
            })
            .map_err(|e| DomainError::Repository(format!("Query failed: {e}")))?;

        let mut projects = Vec::new();
        for item in rows {
            let (id_raw, name, root_path, icon, icon_color, sort_order, created_at) =
                item.map_err(|e| DomainError::Repository(format!("Row read error: {e}")))?;
            let proj_id = ProjectId::parse(&id_raw)?;
            projects.push(Project {
                id: proj_id,
                name,
                root_path,
                icon,
                icon_color,
                sort_order,
                created_at_epoch_s: created_at as u64,
            });
        }

        Ok(projects)
    }

    fn reorder_projects(&self, ordered_ids: &[ProjectId]) -> Result<(), DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .unchecked_transaction()
            .map_err(|e| DomainError::Repository(format!("Failed to start transaction: {e}")))?;

        let mut seen = std::collections::HashSet::new();
        let mut next_order: i64 = 0;

        for id in ordered_ids {
            let id_str = id.to_string();
            if seen.insert(id_str.clone()) {
                let affected = tx
                    .execute(
                        "UPDATE projects SET sort_order = ?1 WHERE id = ?2;",
                        params![next_order, id_str],
                    )
                    .map_err(|e| {
                        DomainError::Repository(format!("Failed to update project order: {e}"))
                    })?;
                if affected > 0 {
                    next_order += 1;
                }
            }
        }

        let remaining_ids: Vec<String> = {
            let mut stmt = tx
                .prepare("SELECT id FROM projects ORDER BY sort_order ASC, created_at_epoch_s ASC;")
                .map_err(|e| {
                    DomainError::Repository(format!("Failed to query remaining projects: {e}"))
                })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| {
                    DomainError::Repository(format!("Failed to read remaining project ids: {e}"))
                })?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| DomainError::Repository(format!("Row read error: {e}")))?
        };

        for id_str in remaining_ids {
            if !seen.contains(&id_str) {
                tx.execute(
                    "UPDATE projects SET sort_order = ?1 WHERE id = ?2;",
                    params![next_order, id_str],
                )
                .map_err(|e| {
                    DomainError::Repository(format!(
                        "Failed to append remaining project order: {e}"
                    ))
                })?;
                next_order += 1;
            }
        }

        tx.commit().map_err(|e| {
            DomainError::Repository(format!("Failed to commit reorder transaction: {e}"))
        })?;

        Ok(())
    }

    fn delete_project(&self, id: &ProjectId) -> Result<bool, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| DomainError::Repository(format!("Database lock poisoned: {e}")))?;

        let rows_affected = conn
            .execute(
                "DELETE FROM projects WHERE id = ?1;",
                params![id.to_string()],
            )
            .map_err(|e| DomainError::Repository(format!("Failed to delete project: {e}")))?;

        Ok(rows_affected > 0)
    }
}
