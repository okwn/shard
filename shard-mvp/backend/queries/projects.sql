-- name: CreateProject :one
INSERT INTO projects (organization_id, slug, name, description, created_by)
VALUES ($1::uuid, $2, $3, $4, $5::uuid)
RETURNING
    id::text,
    organization_id::text,
    slug,
    name,
    description,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text;

-- name: ListProjectsByOrganization :many
SELECT
    id::text,
    organization_id::text,
    slug,
    name,
    description,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM projects
WHERE organization_id = $1::uuid AND archived_at IS NULL
ORDER BY name;

-- name: GetProjectByID :one
SELECT
    id::text,
    organization_id::text,
    slug,
    name,
    description,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM projects
WHERE id = $1::uuid;

-- name: GetProjectBySlug :one
SELECT
    id::text,
    organization_id::text,
    slug,
    name,
    description,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM projects
WHERE organization_id = $1::uuid AND slug = $2 AND archived_at IS NULL;

-- name: UpdateProject :one
UPDATE projects
SET name = $2, description = $3, updated_at = NOW()
WHERE id = $1::uuid
RETURNING
    id::text,
    organization_id::text,
    slug,
    name,
    description,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text;
