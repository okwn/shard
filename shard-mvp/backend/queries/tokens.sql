-- name: CreateAPIToken :one
INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash, role, created_by, expires_at)
VALUES (
    $1::uuid,
    NULLIF($2, '')::uuid,
    $3,
    $4,
    $5,
    $6::shard_role,
    $7::uuid,
    NULLIF($8, '')::timestamptz
)
RETURNING
    id::text,
    organization_id::text,
    project_id::text,
    name,
    token_prefix,
    role::text,
    created_by::text,
    last_used_at::text,
    expires_at::text,
    revoked_at::text,
    created_at::text;

-- name: ListAPITokensByOrganization :many
SELECT
    id::text,
    organization_id::text,
    project_id::text,
    name,
    token_prefix,
    role::text,
    created_by::text,
    last_used_at::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM api_tokens
WHERE organization_id = $1::uuid AND revoked_at IS NULL
ORDER BY created_at DESC;

-- name: GetAPITokenByID :one
SELECT
    id::text,
    organization_id::text,
    project_id::text,
    name,
    token_prefix,
    role::text,
    created_by::text,
    last_used_at::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM api_tokens
WHERE id = $1::uuid;

-- name: GetAPITokenByHash :one
SELECT
    id::text,
    organization_id::text,
    project_id::text,
    name,
    token_prefix,
    role::text,
    created_by::text,
    last_used_at::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM api_tokens
WHERE token_hash = $1 AND revoked_at IS NULL;

-- name: GetAPITokensByPrefix :many
-- Returns all non-revoked tokens with a matching prefix.
-- The caller must verify the full token by comparing hashes.
-- token_hash is returned as hex text so it can be compared with the
-- incoming token's hash (converted to hex via encode(hash, 'hex')).
SELECT
    id::text,
    organization_id::text,
    project_id::text,
    name,
    token_prefix,
    role::text,
    encode(token_hash, 'hex')::text AS token_hash,
    created_by::text,
    last_used_at::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM api_tokens
WHERE token_prefix = $1 AND revoked_at IS NULL;

-- name: RevokeAPIToken :exec
UPDATE api_tokens
SET revoked_at = NOW()
WHERE id = $1::uuid AND revoked_at IS NULL;

-- name: UpdateAPITokenLastUsed :exec
UPDATE api_tokens
SET last_used_at = NOW()
WHERE id = $1::uuid;
