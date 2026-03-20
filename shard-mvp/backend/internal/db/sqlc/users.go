package sqlc

import "context"

const createUserSQL = `
INSERT INTO users (email, password_hash, full_name)
VALUES ($1, $2, $3)
RETURNING id::text, email, password_hash, full_name, created_at, updated_at
`

func (q *Queries) CreateUser(ctx context.Context, email, passwordHash, fullName string) (User, error) {
	var user User
	err := q.db.QueryRow(ctx, createUserSQL, email, passwordHash, fullName).Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&user.FullName,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	return user, err
}

const getUserByEmailSQL = `
SELECT id::text, email, password_hash, full_name, created_at, updated_at
FROM users
WHERE LOWER(email) = LOWER($1)
`

func (q *Queries) GetUserByEmail(ctx context.Context, email string) (User, error) {
	var user User
	err := q.db.QueryRow(ctx, getUserByEmailSQL, email).Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&user.FullName,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	return user, err
}

const getUserByIDSQL = `
SELECT id::text, email, password_hash, full_name, created_at, updated_at
FROM users
WHERE id = $1::uuid
`

func (q *Queries) GetUserByID(ctx context.Context, userID string) (User, error) {
	var user User
	err := q.db.QueryRow(ctx, getUserByIDSQL, userID).Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&user.FullName,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	return user, err
}

const listMembershipsByUserSQL = `
SELECT
    om.id::text,
    om.organization_id::text,
    om.user_id::text,
    om.role::text,
    o.name,
    o.slug,
    om.created_at,
    om.updated_at
FROM organization_members om
JOIN organizations o ON o.id = om.organization_id
WHERE om.user_id = $1::uuid
ORDER BY o.name
`

func (q *Queries) ListMembershipsByUser(ctx context.Context, userID string) ([]UserMembership, error) {
	rows, err := q.db.Query(ctx, listMembershipsByUserSQL, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var memberships []UserMembership
	for rows.Next() {
		var item UserMembership
		if err := rows.Scan(
			&item.ID,
			&item.OrganizationID,
			&item.UserID,
			&item.Role,
			&item.OrganizationName,
			&item.OrganizationSlug,
			&item.CreatedAt,
			&item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		memberships = append(memberships, item)
	}
	return memberships, rows.Err()
}
