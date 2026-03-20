-- name: CreateUser :one
INSERT INTO users (email, password_hash, full_name)
VALUES ($1, $2, $3)
RETURNING id::text, email, password_hash, full_name, created_at::text, updated_at::text;

-- name: GetUserByEmail :one
SELECT id::text, email, password_hash, full_name, created_at::text, updated_at::text
FROM users
WHERE LOWER(email) = LOWER($1);

-- name: GetUserByID :one
SELECT id::text, email, password_hash, full_name, created_at::text, updated_at::text
FROM users
WHERE id = $1::uuid;

-- name: ListMembershipsByUser :many
SELECT
    om.id::text,
    om.organization_id::text,
    om.user_id::text,
    om.role::text,
    o.name         AS organization_name,
    o.slug         AS organization_slug,
    om.created_at::text,
    om.updated_at::text
FROM organization_members om
JOIN organizations o ON o.id = om.organization_id
WHERE om.user_id = $1::uuid
ORDER BY o.name;
