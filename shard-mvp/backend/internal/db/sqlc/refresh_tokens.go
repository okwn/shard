package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createRefreshTokenSQL = `
INSERT INTO refresh_tokens (user_id, token_hash, family_id, user_agent, ip_address, expires_at)
VALUES ($1::uuid, $2, $3::uuid, $4, NULLIF($5, '')::inet, $6)
RETURNING id::text, user_id::text, token_hash, family_id::text, replaced_by_id::text, user_agent, ip_address::text, expires_at, revoked_at, created_at
`

func (q *Queries) CreateRefreshToken(ctx context.Context, userID string, tokenHash []byte, familyID, userAgent, ipAddress string, expiresAt any) (RefreshToken, error) {
	var (
		item        RefreshToken
		replacedBy  pgtype.Text
		ipRef       pgtype.Text
		revokedAt   pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, createRefreshTokenSQL, userID, tokenHash, familyID, userAgent, ipAddress, expiresAt).Scan(
		&item.ID,
		&item.UserID,
		&item.TokenHash,
		&item.FamilyID,
		&replacedBy,
		&item.UserAgent,
		&ipRef,
		&item.ExpiresAt,
		&revokedAt,
		&item.CreatedAt,
	)
	item.ReplacedByID = nullableText(replacedBy)
	item.IPAddress = nullableText(ipRef)
	item.RevokedAt = nullableTime(revokedAt)
	return item, err
}

const getRefreshTokenByHashSQL = `
SELECT id::text, user_id::text, token_hash, family_id::text, replaced_by_id::text, user_agent, ip_address::text, expires_at, revoked_at, created_at
FROM refresh_tokens
WHERE token_hash = $1
FOR UPDATE
`

func (q *Queries) GetRefreshTokenByHash(ctx context.Context, hash []byte) (RefreshToken, error) {
	var (
		item       RefreshToken
		replacedBy pgtype.Text
		ipRef      pgtype.Text
		revokedAt  pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getRefreshTokenByHashSQL, hash).Scan(
		&item.ID,
		&item.UserID,
		&item.TokenHash,
		&item.FamilyID,
		&replacedBy,
		&item.UserAgent,
		&ipRef,
		&item.ExpiresAt,
		&revokedAt,
		&item.CreatedAt,
	)
	item.ReplacedByID = nullableText(replacedBy)
	item.IPAddress = nullableText(ipRef)
	item.RevokedAt = nullableTime(revokedAt)
	return item, err
}

const revokeRefreshTokenSQL = `
UPDATE refresh_tokens
SET revoked_at = NOW(), replaced_by_id = NULLIF($2, '')::uuid
WHERE id = $1::uuid AND revoked_at IS NULL
`

func (q *Queries) RevokeRefreshToken(ctx context.Context, refreshTokenID, replacedByID string) error {
	_, err := q.db.Exec(ctx, revokeRefreshTokenSQL, refreshTokenID, replacedByID)
	return err
}

const revokeRefreshTokenByHashSQL = `
UPDATE refresh_tokens
SET revoked_at = NOW()
WHERE token_hash = $1 AND revoked_at IS NULL
`

func (q *Queries) RevokeRefreshTokenByHash(ctx context.Context, hash []byte) error {
	_, err := q.db.Exec(ctx, revokeRefreshTokenByHashSQL, hash)
	return err
}
