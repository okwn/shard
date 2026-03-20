-- name: CreateSecret :one
INSERT INTO secrets (project_id, environment_id, key, description, latest_version, created_by)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid)
RETURNING
    id::text,
    project_id::text,
    environment_id::text,
    key,
    description,
    latest_version,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text;

-- name: ListSecretsByEnvironment :many
SELECT
    id::text,
    project_id::text,
    environment_id::text,
    key,
    description,
    latest_version,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM secrets
WHERE environment_id = $1::uuid AND archived_at IS NULL
ORDER BY key;

-- name: GetSecretByID :one
SELECT
    id::text,
    project_id::text,
    environment_id::text,
    key,
    description,
    latest_version,
    created_by::text,
    archived_at::text,
    created_at::text,
    updated_at::text
FROM secrets
WHERE id = $1::uuid AND archived_at IS NULL;

-- name: CreateSecretVersion :one
INSERT INTO secret_versions (secret_id, version, ciphertext, nonce, key_version, created_by)
VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid)
RETURNING
    id::text,
    secret_id::text,
    version,
    ciphertext,
    nonce,
    key_version,
    created_by::text,
    created_at::text;

-- name: GetLatestSecretVersion :one
SELECT
    sv.id::text,
    sv.secret_id::text,
    sv.version,
    sv.ciphertext,
    sv.nonce,
    sv.key_version,
    sv.created_by::text,
    sv.created_at::text
FROM secret_versions sv
JOIN secrets s ON s.id = sv.secret_id
WHERE sv.secret_id = $1::uuid AND sv.version = s.latest_version;

-- name: GetSecretVersion :one
SELECT
    id::text,
    secret_id::text,
    version,
    ciphertext,
    nonce,
    key_version,
    created_by::text,
    created_at::text
FROM secret_versions
WHERE secret_id = $1::uuid AND version = $2;

-- name: ListSecretVersions :many
SELECT
    sv.id::text,
    sv.secret_id::text,
    sv.version,
    sv.ciphertext,
    sv.nonce,
    sv.key_version,
    sv.created_by::text,
    sv.created_at::text
FROM secret_versions sv
WHERE sv.secret_id = $1::uuid
ORDER BY sv.version DESC;

-- name: UpdateSecretLatestVersion :exec
UPDATE secrets
SET latest_version = $2, updated_at = NOW()
WHERE id = $1::uuid;

-- name: SoftDeleteSecret :exec
UPDATE secrets
SET archived_at = NOW(), updated_at = NOW()
WHERE id = $1::uuid AND archived_at IS NULL;
