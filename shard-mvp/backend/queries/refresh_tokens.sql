-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (user_id, token_hash, family_id, user_agent, ip_address, expires_at)
VALUES (
    $1::uuid,
    $2,
    $3::uuid,
    $4,
    NULLIF($5, '')::inet,
    $6
)
RETURNING
    id::text,
    user_id::text,
    token_hash,
    family_id::text,
    replaced_by_id::text,
    user_agent,
    ip_address::text,
    expires_at::text,
    revoked_at::text,
    created_at::text;

-- name: GetRefreshTokenByHash :one
SELECT
    id::text,
    user_id::text,
    token_hash,
    family_id::text,
    replaced_by_id::text,
    user_agent,
    ip_address::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM refresh_tokens
WHERE token_hash = $1
FOR UPDATE;

-- name: RevokeRefreshToken :exec
UPDATE refresh_tokens
SET revoked_at = NOW(), replaced_by_id = NULLIF($2, '')::uuid
WHERE id = $1::uuid AND revoked_at IS NULL;

-- name: RevokeRefreshTokenByHash :exec
UPDATE refresh_tokens
SET revoked_at = NOW()
WHERE token_hash = $1 AND revoked_at IS NULL;

-- name: RevokeRefreshTokenFamily :exec
UPDATE refresh_tokens
SET revoked_at = NOW()
WHERE family_id = $1::uuid AND revoked_at IS NULL;

-- name: ListActiveRefreshTokensByUser :many
SELECT
    id::text,
    user_id::text,
    token_hash,
    family_id::text,
    replaced_by_id::text,
    user_agent,
    ip_address::text,
    expires_at::text,
    revoked_at::text,
    created_at::text
FROM refresh_tokens
WHERE user_id = $1::uuid AND revoked_at IS NULL AND expires_at > NOW()
ORDER BY created_at DESC;
