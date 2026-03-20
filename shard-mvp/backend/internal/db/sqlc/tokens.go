package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createAPITokenSQL = `
INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash, role, created_by, expires_at)
VALUES ($1::uuid, NULLIF($2, '')::uuid, $3, $4, $5, $6::shard_role, $7::uuid, $8)
RETURNING id::text, organization_id::text, project_id::text, name, token_prefix, role::text, created_by::text, last_used_at, expires_at, revoked_at, created_at
`

func (q *Queries) CreateAPIToken(ctx context.Context, organizationID, projectID, name, tokenPrefix string, tokenHash []byte, role, createdBy string, expiresAt *pgtype.Timestamptz) (APIToken, error) {
	var (
		item       APIToken
		projectRef pgtype.Text
		lastUsed   pgtype.Timestamptz
		expiresRef pgtype.Timestamptz
		revokedRef pgtype.Timestamptz
	)

	var expiry any
	if expiresAt != nil {
		expiry = *expiresAt
	}

	err := q.db.QueryRow(ctx, createAPITokenSQL, organizationID, projectID, name, tokenPrefix, tokenHash, role, createdBy, expiry).Scan(
		&item.ID,
		&item.OrganizationID,
		&projectRef,
		&item.Name,
		&item.TokenPrefix,
		&item.Role,
		&item.CreatedBy,
		&lastUsed,
		&expiresRef,
		&revokedRef,
		&item.CreatedAt,
	)
	item.ProjectID = nullableText(projectRef)
	item.LastUsedAt = nullableTime(lastUsed)
	item.ExpiresAt = nullableTime(expiresRef)
	item.RevokedAt = nullableTime(revokedRef)
	return item, err
}

const listAPITokensByOrganizationSQL = `
SELECT id::text, organization_id::text, project_id::text, name, token_prefix, role::text, created_by::text, last_used_at, expires_at, revoked_at, created_at
FROM api_tokens
WHERE organization_id = $1::uuid
ORDER BY created_at DESC
`

func (q *Queries) ListAPITokensByOrganization(ctx context.Context, organizationID string) ([]APIToken, error) {
	rows, err := q.db.Query(ctx, listAPITokensByOrganizationSQL, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []APIToken
	for rows.Next() {
		var (
			item       APIToken
			projectRef pgtype.Text
			lastUsed   pgtype.Timestamptz
			expiresRef pgtype.Timestamptz
			revokedRef pgtype.Timestamptz
		)
		if err := rows.Scan(
			&item.ID,
			&item.OrganizationID,
			&projectRef,
			&item.Name,
			&item.TokenPrefix,
			&item.Role,
			&item.CreatedBy,
			&lastUsed,
			&expiresRef,
			&revokedRef,
			&item.CreatedAt,
		); err != nil {
			return nil, err
		}
		item.ProjectID = nullableText(projectRef)
		item.LastUsedAt = nullableTime(lastUsed)
		item.ExpiresAt = nullableTime(expiresRef)
		item.RevokedAt = nullableTime(revokedRef)
		items = append(items, item)
	}
	return items, rows.Err()
}

const getAPITokenByIDSQL = `
SELECT id::text, organization_id::text, project_id::text, name, token_prefix, role::text, created_by::text, last_used_at, expires_at, revoked_at, created_at
FROM api_tokens
WHERE id = $1::uuid
`

func (q *Queries) GetAPITokenByID(ctx context.Context, tokenID string) (APIToken, error) {
	var (
		item       APIToken
		projectRef pgtype.Text
		lastUsed   pgtype.Timestamptz
		expiresRef pgtype.Timestamptz
		revokedRef pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getAPITokenByIDSQL, tokenID).Scan(
		&item.ID,
		&item.OrganizationID,
		&projectRef,
		&item.Name,
		&item.TokenPrefix,
		&item.Role,
		&item.CreatedBy,
		&lastUsed,
		&expiresRef,
		&revokedRef,
		&item.CreatedAt,
	)
	item.ProjectID = nullableText(projectRef)
	item.LastUsedAt = nullableTime(lastUsed)
	item.ExpiresAt = nullableTime(expiresRef)
	item.RevokedAt = nullableTime(revokedRef)
	return item, err
}

const revokeAPITokenSQL = `
UPDATE api_tokens
SET revoked_at = NOW()
WHERE id = $1::uuid AND revoked_at IS NULL
`

func (q *Queries) RevokeAPIToken(ctx context.Context, tokenID string) error {
	_, err := q.db.Exec(ctx, revokeAPITokenSQL, tokenID)
	return err
}

const getAPITokensByPrefixSQL = `
SELECT id::text, organization_id::text, project_id::text, name, token_prefix, role::text, created_by::text, last_used_at::text, expires_at::text, revoked_at::text, created_at::text, encode(token_hash, 'hex')::text AS token_hash_hex
FROM api_tokens
WHERE token_prefix = $1 AND revoked_at IS NULL
`

type APITokenWithHash struct {
	APIToken
	TokenHashHex string
}

func (q *Queries) GetAPITokensByPrefix(ctx context.Context, prefix string) ([]APITokenWithHash, error) {
	rows, err := q.db.Query(ctx, getAPITokensByPrefixSQL, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []APITokenWithHash
	for rows.Next() {
		var (
			item       APITokenWithHash
			projectRef pgtype.Text
			lastUsed   pgtype.Timestamptz
			expiresRef pgtype.Timestamptz
			revokedRef pgtype.Timestamptz
		)
		if err := rows.Scan(
			&item.ID,
			&item.OrganizationID,
			&projectRef,
			&item.Name,
			&item.TokenPrefix,
			&item.Role,
			&item.CreatedBy,
			&lastUsed,
			&expiresRef,
			&revokedRef,
			&item.CreatedAt,
			&item.TokenHashHex,
		); err != nil {
			return nil, err
		}
		item.ProjectID = nullableText(projectRef)
		item.LastUsedAt = nullableTime(lastUsed)
		item.ExpiresAt = nullableTime(expiresRef)
		item.RevokedAt = nullableTime(revokedRef)
		items = append(items, item)
	}
	return items, rows.Err()
}
