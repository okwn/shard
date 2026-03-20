-- name: CreateEnvironment :one
INSERT INTO environments (project_id, slug, name, created_by)
VALUES ($1::uuid, $2, $3, $4::uuid)
RETURNING
    id::text,
    project_id::text,
    slug,
    name,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text;

-- name: ListEnvironmentsByProject :many
SELECT
    id::text,
    project_id::text,
    slug,
    name,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM environments
WHERE project_id = $1::uuid AND archived_at IS NULL
ORDER BY name;

-- name: GetEnvironmentByID :one
SELECT
    id::text,
    project_id::text,
    slug,
    name,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM environments
WHERE id = $1::uuid;

-- name: GetEnvironmentBySlug :one
SELECT
    id::text,
    project_id::text,
    slug,
    name,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM environments
WHERE project_id = $1::uuid AND slug = $2 AND archived_at IS NULL;
