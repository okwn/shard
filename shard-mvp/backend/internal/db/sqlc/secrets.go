package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createSecretSQL = `
INSERT INTO secrets (project_id, environment_id, key, description, latest_version, created_by)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid)
RETURNING id::text, project_id::text, environment_id::text, key, description, latest_version, created_by::text, archived_at, created_at, updated_at
`

func (q *Queries) CreateSecret(ctx context.Context, projectID, environmentID, key, description string, latestVersion int32, createdBy string) (Secret, error) {
	var (
		secret   Secret
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, createSecretSQL, projectID, environmentID, key, description, latestVersion, createdBy).Scan(
		&secret.ID,
		&secret.ProjectID,
		&secret.EnvironmentID,
		&secret.Key,
		&secret.Description,
		&secret.LatestVersion,
		&secret.CreatedBy,
		&archived,
		&secret.CreatedAt,
		&secret.UpdatedAt,
	)
	secret.ArchivedAt = nullableTime(archived)
	return secret, err
}

const listSecretsByEnvironmentSQL = `
SELECT id::text, project_id::text, environment_id::text, key, description, latest_version, created_by::text, archived_at, created_at, updated_at
FROM secrets
WHERE environment_id = $1::uuid AND archived_at IS NULL
ORDER BY key
`

func (q *Queries) ListSecretsByEnvironment(ctx context.Context, environmentID string) ([]Secret, error) {
	rows, err := q.db.Query(ctx, listSecretsByEnvironmentSQL, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var secrets []Secret
	for rows.Next() {
		var (
			secret   Secret
			archived pgtype.Timestamptz
		)
		if err := rows.Scan(
			&secret.ID,
			&secret.ProjectID,
			&secret.EnvironmentID,
			&secret.Key,
			&secret.Description,
			&secret.LatestVersion,
			&secret.CreatedBy,
			&archived,
			&secret.CreatedAt,
			&secret.UpdatedAt,
		); err != nil {
			return nil, err
		}
		secret.ArchivedAt = nullableTime(archived)
		secrets = append(secrets, secret)
	}
	return secrets, rows.Err()
}

const getSecretByIDSQL = `
SELECT id::text, project_id::text, environment_id::text, key, description, latest_version, created_by::text, archived_at, created_at, updated_at
FROM secrets
WHERE id = $1::uuid AND archived_at IS NULL
`

func (q *Queries) GetSecretByID(ctx context.Context, secretID string) (Secret, error) {
	var (
		secret   Secret
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getSecretByIDSQL, secretID).Scan(
		&secret.ID,
		&secret.ProjectID,
		&secret.EnvironmentID,
		&secret.Key,
		&secret.Description,
		&secret.LatestVersion,
		&secret.CreatedBy,
		&archived,
		&secret.CreatedAt,
		&secret.UpdatedAt,
	)
	secret.ArchivedAt = nullableTime(archived)
	return secret, err
}

const createSecretVersionSQL = `
INSERT INTO secret_versions (secret_id, version, ciphertext, nonce, key_version, created_by)
VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid)
RETURNING id::text, secret_id::text, version, ciphertext, nonce, key_version, created_by::text, created_at
`

func (q *Queries) CreateSecretVersion(ctx context.Context, secretID string, version int32, ciphertext, nonce []byte, keyVersion int32, createdBy string) (SecretVersion, error) {
	var item SecretVersion
	err := q.db.QueryRow(ctx, createSecretVersionSQL, secretID, version, ciphertext, nonce, keyVersion, createdBy).Scan(
		&item.ID,
		&item.SecretID,
		&item.Version,
		&item.Ciphertext,
		&item.Nonce,
		&item.KeyVersion,
		&item.CreatedBy,
		&item.CreatedAt,
	)
	return item, err
}

const getLatestSecretVersionSQL = `
SELECT
    sv.id::text,
    sv.secret_id::text,
    sv.version,
    sv.ciphertext,
    sv.nonce,
    sv.key_version,
    sv.created_by::text,
    sv.created_at
FROM secret_versions sv
JOIN secrets s ON s.id = sv.secret_id
WHERE sv.secret_id = $1::uuid AND sv.version = s.latest_version
`

func (q *Queries) GetLatestSecretVersion(ctx context.Context, secretID string) (SecretVersion, error) {
	var item SecretVersion
	err := q.db.QueryRow(ctx, getLatestSecretVersionSQL, secretID).Scan(
		&item.ID,
		&item.SecretID,
		&item.Version,
		&item.Ciphertext,
		&item.Nonce,
		&item.KeyVersion,
		&item.CreatedBy,
		&item.CreatedAt,
	)
	return item, err
}

const updateSecretLatestVersionSQL = `
UPDATE secrets
SET latest_version = $2, updated_at = NOW()
WHERE id = $1::uuid
`

func (q *Queries) UpdateSecretLatestVersion(ctx context.Context, secretID string, latestVersion int32) error {
	_, err := q.db.Exec(ctx, updateSecretLatestVersionSQL, secretID, latestVersion)
	return err
}

const softDeleteSecretSQL = `
UPDATE secrets
SET archived_at = NOW(), updated_at = NOW()
WHERE id = $1::uuid AND archived_at IS NULL
`

func (q *Queries) SoftDeleteSecret(ctx context.Context, secretID string) error {
	_, err := q.db.Exec(ctx, softDeleteSecretSQL, secretID)
	return err
}
