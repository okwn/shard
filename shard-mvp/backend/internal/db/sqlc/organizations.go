package sqlc

import "context"

const createOrganizationSQL = `
INSERT INTO organizations (slug, name, created_by)
VALUES ($1, $2, $3::uuid)
RETURNING id::text, slug, name, created_by::text, created_at, updated_at
`

func (q *Queries) CreateOrganization(ctx context.Context, slug, name, createdBy string) (Organization, error) {
	var org Organization
	err := q.db.QueryRow(ctx, createOrganizationSQL, slug, name, createdBy).Scan(
		&org.ID,
		&org.Slug,
		&org.Name,
		&org.CreatedBy,
		&org.CreatedAt,
		&org.UpdatedAt,
	)
	return org, err
}

const getOrganizationByIDSQL = `
SELECT id::text, slug, name, created_by::text, created_at, updated_at
FROM organizations
WHERE id = $1::uuid
`

func (q *Queries) GetOrganizationByID(ctx context.Context, organizationID string) (Organization, error) {
	var org Organization
	err := q.db.QueryRow(ctx, getOrganizationByIDSQL, organizationID).Scan(
		&org.ID,
		&org.Slug,
		&org.Name,
		&org.CreatedBy,
		&org.CreatedAt,
		&org.UpdatedAt,
	)
	return org, err
}

const getOrganizationBySlugSQL = `
SELECT id::text, slug, name, created_by::text, created_at, updated_at
FROM organizations
WHERE slug = $1
`

func (q *Queries) GetOrganizationBySlug(ctx context.Context, slug string) (Organization, error) {
	var org Organization
	err := q.db.QueryRow(ctx, getOrganizationBySlugSQL, slug).Scan(
		&org.ID,
		&org.Slug,
		&org.Name,
		&org.CreatedBy,
		&org.CreatedAt,
		&org.UpdatedAt,
	)
	return org, err
}

const createOrganizationMemberSQL = `
INSERT INTO organization_members (organization_id, user_id, role, invited_by)
VALUES ($1::uuid, $2::uuid, $3::shard_role, NULLIF($4, '')::uuid)
RETURNING id::text, organization_id::text, user_id::text, role::text, created_at, updated_at
`

func (q *Queries) CreateOrganizationMember(ctx context.Context, organizationID, userID, role, invitedBy string) (OrganizationMember, error) {
	var member OrganizationMember
	err := q.db.QueryRow(ctx, createOrganizationMemberSQL, organizationID, userID, role, invitedBy).Scan(
		&member.ID,
		&member.OrganizationID,
		&member.UserID,
		&member.Role,
		&member.CreatedAt,
		&member.UpdatedAt,
	)
	return member, err
}

const getOrganizationMemberSQL = `
SELECT id::text, organization_id::text, user_id::text, role::text, created_at, updated_at
FROM organization_members
WHERE organization_id = $1::uuid AND user_id = $2::uuid
`

func (q *Queries) GetOrganizationMember(ctx context.Context, organizationID, userID string) (OrganizationMember, error) {
	var member OrganizationMember
	err := q.db.QueryRow(ctx, getOrganizationMemberSQL, organizationID, userID).Scan(
		&member.ID,
		&member.OrganizationID,
		&member.UserID,
		&member.Role,
		&member.CreatedAt,
		&member.UpdatedAt,
	)
	return member, err
}

const getOrganizationMemberByIDSQL = `
SELECT id::text, organization_id::text, user_id::text, role::text, created_at, updated_at
FROM organization_members
WHERE id = $1::uuid
`

func (q *Queries) GetOrganizationMemberByID(ctx context.Context, memberID string) (OrganizationMember, error) {
	var member OrganizationMember
	err := q.db.QueryRow(ctx, getOrganizationMemberByIDSQL, memberID).Scan(
		&member.ID,
		&member.OrganizationID,
		&member.UserID,
		&member.Role,
		&member.CreatedAt,
		&member.UpdatedAt,
	)
	return member, err
}

const listOrganizationMembersSQL = `
SELECT
    om.id::text,
    om.organization_id::text,
    om.user_id::text,
    om.role::text,
    u.email,
    u.full_name,
    om.created_at,
    om.updated_at
FROM organization_members om
JOIN users u ON u.id = om.user_id
WHERE om.organization_id = $1::uuid
ORDER BY u.email
`

func (q *Queries) ListOrganizationMembers(ctx context.Context, organizationID string) ([]OrganizationMemberWithUser, error) {
	rows, err := q.db.Query(ctx, listOrganizationMembersSQL, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var members []OrganizationMemberWithUser
	for rows.Next() {
		var member OrganizationMemberWithUser
		if err := rows.Scan(
			&member.ID,
			&member.OrganizationID,
			&member.UserID,
			&member.Role,
			&member.Email,
			&member.FullName,
			&member.CreatedAt,
			&member.UpdatedAt,
		); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

const updateOrganizationMemberRoleSQL = `
UPDATE organization_members
SET role = $2::shard_role, updated_at = NOW()
WHERE id = $1::uuid
RETURNING id::text, organization_id::text, user_id::text, role::text, created_at, updated_at
`

func (q *Queries) UpdateOrganizationMemberRole(ctx context.Context, memberID, role string) (OrganizationMember, error) {
	var member OrganizationMember
	err := q.db.QueryRow(ctx, updateOrganizationMemberRoleSQL, memberID, role).Scan(
		&member.ID,
		&member.OrganizationID,
		&member.UserID,
		&member.Role,
		&member.CreatedAt,
		&member.UpdatedAt,
	)
	return member, err
}
