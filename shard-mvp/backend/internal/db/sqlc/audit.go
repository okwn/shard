package sqlc

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const createAuditLogSQL = `
INSERT INTO audit_logs (
    organization_id,
    actor_user_id,
    action,
    resource_type,
    resource_id,
    project_id,
    environment_id,
    request_id,
    ip_address,
    user_agent,
    metadata
) VALUES (
    NULLIF($1, '')::uuid,
    NULLIF($2, '')::uuid,
    $3,
    $4,
    NULLIF($5, '')::uuid,
    NULLIF($6, '')::uuid,
    NULLIF($7, '')::uuid,
    $8,
    NULLIF($9, '')::inet,
    $10,
    $11::jsonb
)
`

func (q *Queries) CreateAuditLog(ctx context.Context, organizationID, actorUserID, action, resourceType, resourceID, projectID, environmentID, requestID, ipAddress, userAgent, metadata string) error {
	_, err := q.db.Exec(ctx, createAuditLogSQL, organizationID, actorUserID, action, resourceType, resourceID, projectID, environmentID, requestID, ipAddress, userAgent, metadata)
	return err
}

const listAuditLogsSQL = `
SELECT
    id,
    organization_id::text,
    actor_user_id::text,
    action,
    resource_type,
    resource_id::text,
    project_id::text,
    environment_id::text,
    request_id,
    ip_address::text,
    user_agent,
    metadata,
    created_at
FROM audit_logs
WHERE organization_id = $1::uuid
ORDER BY created_at DESC
LIMIT $2
`

func (q *Queries) ListAuditLogs(ctx context.Context, organizationID string, limit int32) ([]AuditLog, error) {
	rows, err := q.db.Query(ctx, listAuditLogsSQL, organizationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []AuditLog
	for rows.Next() {
		var (
			item          AuditLog
			orgID         pgtype.Text
			actorUserID   pgtype.Text
			resourceID    pgtype.Text
			projectID     pgtype.Text
			environmentID pgtype.Text
			ipAddress     pgtype.Text
		)
		if err := rows.Scan(
			&item.ID,
			&orgID,
			&actorUserID,
			&item.Action,
			&item.ResourceType,
			&resourceID,
			&projectID,
			&environmentID,
			&item.RequestID,
			&ipAddress,
			&item.UserAgent,
			&item.Metadata,
			&item.CreatedAt,
		); err != nil {
			return nil, err
		}
		item.OrganizationID = nullableText(orgID)
		item.ActorUserID = nullableText(actorUserID)
		item.ResourceID = nullableText(resourceID)
		item.ProjectID = nullableText(projectID)
		item.EnvironmentID = nullableText(environmentID)
		item.IPAddress = nullableText(ipAddress)
		items = append(items, item)
	}
	return items, rows.Err()
}
