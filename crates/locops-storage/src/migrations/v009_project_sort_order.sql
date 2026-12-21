ALTER TABLE projects ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;

WITH ordered AS (
    SELECT id, (ROW_NUMBER() OVER (ORDER BY created_at_epoch_s ASC, id ASC) - 1) AS ord
    FROM projects
)
UPDATE projects
SET sort_order = (SELECT ord FROM ordered WHERE ordered.id = projects.id);
