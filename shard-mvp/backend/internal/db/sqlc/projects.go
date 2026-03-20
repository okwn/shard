package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createProjectSQL = `
INSERT INTO projects (organization_id, slug, name, description, created_by)
VALUES ($1::uuid, $2, $3, $4, $5::uuid)
RETURNING id::text, organization_id::text, slug, name, description, created_by::text, archived_at, created_at, updated_at
`

func (q *Queries) CreateProject(ctx context.Context, organizationID, slug, name, description, createdBy string) (Project, error) {
	var (
		project Project
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, createProjectSQL, organizationID, slug, name, description, createdBy).Scan(
		&project.ID,
		&project.OrganizationID,
		&project.Slug,
		&project.Name,
		&project.Description,
		&project.CreatedBy,
		&archived,
		&project.CreatedAt,
		&project.UpdatedAt,
	)
	project.ArchivedAt = nullableTime(archived)
	return project, err
}

const listProjectsByOrganizationSQL = `
SELECT id::text, organization_id::text, slug, name, description, created_by::text, archived_at, created_at, updated_at
FROM projects
WHERE organization_id = $1::uuid AND archived_at IS NULL
ORDER BY name
`

func (q *Queries) ListProjectsByOrganization(ctx context.Context, organizationID string) ([]Project, error) {
	rows, err := q.db.Query(ctx, listProjectsByOrganizationSQL, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var projects []Project
	for rows.Next() {
		var (
			project  Project
			archived pgtype.Timestamptz
		)
		if err := rows.Scan(
			&project.ID,
			&project.OrganizationID,
			&project.Slug,
			&project.Name,
			&project.Description,
			&project.CreatedBy,
			&archived,
			&project.CreatedAt,
			&project.UpdatedAt,
		); err != nil {
			return nil, err
		}
		project.ArchivedAt = nullableTime(archived)
		projects = append(projects, project)
	}
	return projects, rows.Err()
}

const getProjectByIDSQL = `
SELECT id::text, organization_id::text, slug, name, description, created_by::text, archived_at, created_at, updated_at
FROM projects
WHERE id = $1::uuid
`

func (q *Queries) GetProjectByID(ctx context.Context, projectID string) (Project, error) {
	var (
		project  Project
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getProjectByIDSQL, projectID).Scan(
		&project.ID,
		&project.OrganizationID,
		&project.Slug,
		&project.Name,
		&project.Description,
		&project.CreatedBy,
		&archived,
		&project.CreatedAt,
		&project.UpdatedAt,
	)
	project.ArchivedAt = nullableTime(archived)
	return project, err
}

const getProjectBySlugSQL = `
SELECT id::text, organization_id::text, slug, name, description, created_by::text, archived_at, created_at, updated_at
FROM projects
WHERE organization_id = $1::uuid AND slug = $2 AND archived_at IS NULL
`

func (q *Queries) GetProjectBySlug(ctx context.Context, organizationID, slug string) (Project, error) {
	var (
		project  Project
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getProjectBySlugSQL, organizationID, slug).Scan(
		&project.ID,
		&project.OrganizationID,
		&project.Slug,
		&project.Name,
		&project.Description,
		&project.CreatedBy,
		&archived,
		&project.CreatedAt,
		&project.UpdatedAt,
	)
	project.ArchivedAt = nullableTime(archived)
	return project, err
}

const updateProjectSQL = `
UPDATE projects
SET name = $2, description = $3, updated_at = NOW()
WHERE id = $1::uuid
RETURNING id::text, organization_id::text, slug, name, description, created_by::text, archived_at, created_at, updated_at
`

func (q *Queries) UpdateProject(ctx context.Context, projectID, name, description string) (Project, error) {
	var (
		project  Project
		archived pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, updateProjectSQL, projectID, name, description).Scan(
		&project.ID,
		&project.OrganizationID,
		&project.Slug,
		&project.Name,
		&project.Description,
		&project.CreatedBy,
		&archived,
		&project.CreatedAt,
		&project.UpdatedAt,
	)
	project.ArchivedAt = nullableTime(archived)
	return project, err
}
