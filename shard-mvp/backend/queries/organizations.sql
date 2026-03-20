-- name: CreateOrganization :one
INSERT INTO organizations (slug, name, created_by)
VALUES ($1, $2, $3::uuid)
RETURNING id::text, slug, name, created_by::text, created_at::text, updated_at::text;

-- name: GetOrganizationByID :one
SELECT id::text, slug, name, created_by::text, created_at::text, updated_at::text
FROM organizations
WHERE id = $1::uuid;

-- name: GetOrganizationBySlug :one
SELECT id::text, slug, name, created_by::text, created_at::text, updated_at::text
FROM organizations
WHERE slug = $1;

-- name: CreateOrganizationMember :one
INSERT INTO organization_members (organization_id, user_id, role, invited_by)
VALUES ($1::uuid, $2::uuid, $3::shard_role, NULLIF($4, '')::uuid)
RETURNING id::text, organization_id::text, user_id::text, role::text, created_at::text, updated_at::text;

-- name: GetOrganizationMember :one
SELECT id::text, organization_id::text, user_id::text, role::text, created_at::text, updated_at::text
FROM organization_members
WHERE organization_id = $1::uuid AND user_id = $2::uuid;

-- name: GetOrganizationMemberByID :one
SELECT id::text, organization_id::text, user_id::text, role::text, created_at::text, updated_at::text
FROM organization_members
WHERE id = $1::uuid;

-- name: ListOrganizationMembers :many
SELECT
    om.id::text,
    om.organization_id::text,
    om.user_id::text,
    om.role::text,
    u.email,
    u.full_name,
    om.created_at::text,
    om.updated_at::text
FROM organization_members om
JOIN users u ON u.id = om.user_id
WHERE om.organization_id = $1::uuid
ORDER BY u.email;

-- name: UpdateOrganizationMemberRole :one
UPDATE organization_members
SET role = $2::shard_role, updated_at = NOW()
WHERE id = $1::uuid
RETURNING id::text, organization_id::text, user_id::text, role::text, created_at::text, updated_at::text;
