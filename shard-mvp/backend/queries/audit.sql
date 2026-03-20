-- name: CreateAuditLog :exec
INSERT INTO audit_logs (
    organization_id,
    actor_user_id,
    action,
    resource_type,
    resource_id,
    project_id,
    environment_id,
    request_id,
    ip_address,
    user_agent,
    metadata
) VALUES (
    NULLIF($1, '')::uuid,
    NULLIF($2, '')::uuid,
    $3,
    $4,
    NULLIF($5, '')::uuid,
    NULLIF($6, '')::uuid,
    NULLIF($7, '')::uuid,
    $8,
    NULLIF($9, '')::inet,
    $10,
    $11::jsonb
);

-- name: ListAuditLogs :many
SELECT
    id,
    organization_id::text,
    actor_user_id::text,
    action,
    resource_type,
    resource_id::text,
    project_id::text,
    environment_id::text,
    request_id,
    ip_address::text,
    user_agent,
    metadata,
    created_at::text
FROM audit_logs
WHERE organization_id = $1::uuid
ORDER BY created_at DESC
LIMIT $2;

-- name: ListAuditLogsByActor :many
SELECT
    id,
    organization_id::text,
    actor_user_id::text,
    action,
    resource_type,
    resource_id::text,
    project_id::text,
    environment_id::text,
    request_id,
    ip_address::text,
    user_agent,
    metadata,
    created_at::text
FROM audit_logs
WHERE actor_user_id = $1::uuid
ORDER BY created_at DESC
LIMIT $2;

-- name: ListAuditLogsByResource :many
SELECT
    id,
    organization_id::text,
    actor_user_id::text,
    action,
    resource_type,
    resource_id::text,
    project_id::text,
    environment_id::text,
    request_id,
    ip_address::text,
    user_agent,
    metadata,
    created_at::text
FROM audit_logs
WHERE resource_type = $1 AND resource_id = $2::uuid
ORDER BY created_at DESC
LIMIT $3;
