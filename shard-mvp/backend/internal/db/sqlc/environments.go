package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createEnvironmentSQL = `
INSERT INTO environments (project_id, slug, name, created_by)
VALUES ($1::uuid, $2, $3, $4::uuid)
RETURNING id::text, project_id::text, slug, name, created_by::text, archived_at, created_at, updated_at
`

func (q *Queries) CreateEnvironment(ctx context.Context, projectID, slug, name, createdBy string) (Environment, error) {
	var (
		environment Environment
		archived    pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, createEnvironmentSQL, projectID, slug, name, createdBy).Scan(
		&environment.ID,
		&environment.ProjectID,
		&environment.Slug,
		&environment.Name,
		&environment.CreatedBy,
		&archived,
		&environment.CreatedAt,
		&environment.UpdatedAt,
	)
	environment.ArchivedAt = nullableTime(archived)
	return environment, err
}

const listEnvironmentsByProjectSQL = `
SELECT id::text, project_id::text, slug, name, created_by::text, archived_at, created_at, updated_at
FROM environments
WHERE project_id = $1::uuid AND archived_at IS NULL
ORDER BY name
`

func (q *Queries) ListEnvironmentsByProject(ctx context.Context, projectID string) ([]Environment, error) {
	rows, err := q.db.Query(ctx, listEnvironmentsByProjectSQL, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var environments []Environment
	for rows.Next() {
		var (
			environment Environment
			archived    pgtype.Timestamptz
		)
		if err := rows.Scan(
			&environment.ID,
			&environment.ProjectID,
			&environment.Slug,
			&environment.Name,
			&environment.CreatedBy,
			&archived,
			&environment.CreatedAt,
			&environment.UpdatedAt,
		); err != nil {
			return nil, err
		}
		environment.ArchivedAt = nullableTime(archived)
		environments = append(environments, environment)
	}
	return environments, rows.Err()
}

const getEnvironmentByIDSQL = `
SELECT id::text, project_id::text, slug, name, created_by::text, archived_at, created_at, updated_at
FROM environments
WHERE id = $1::uuid
`

func (q *Queries) GetEnvironmentByID(ctx context.Context, environmentID string) (Environment, error) {
	var (
		environment Environment
		archived    pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getEnvironmentByIDSQL, environmentID).Scan(
		&environment.ID,
		&environment.ProjectID,
		&environment.Slug,
		&environment.Name,
		&environment.CreatedBy,
		&archived,
		&environment.CreatedAt,
		&environment.UpdatedAt,
	)
	environment.ArchivedAt = nullableTime(archived)
	return environment, err
}

const getEnvironmentBySlugSQL = `
SELECT id::text, project_id::text, slug, name, created_by::text, archived_at, created_at, updated_at
FROM environments
WHERE project_id = $1::uuid AND slug = $2 AND archived_at IS NULL
`

func (q *Queries) GetEnvironmentBySlug(ctx context.Context, projectID, slug string) (Environment, error) {
	var (
		environment Environment
		archived    pgtype.Timestamptz
	)
	err := q.db.QueryRow(ctx, getEnvironmentBySlugSQL, projectID, slug).Scan(
		&environment.ID,
		&environment.ProjectID,
		&environment.Slug,
		&environment.Name,
		&environment.CreatedBy,
		&archived,
		&environment.CreatedAt,
		&environment.UpdatedAt,
	)
	environment.ArchivedAt = nullableTime(archived)
	return environment, err
}
