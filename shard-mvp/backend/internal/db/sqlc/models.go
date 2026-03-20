package sqlc

import (
	"time"
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"password_hash"`
	FullName     string    `json:"full_name"`
	CreatedAt    string    `json:"created_at"`
	UpdatedAt    string    `json:"updated_at"`
}

type UserMembership struct {
	ID               string `json:"id"`
	OrganizationID    string `json:"organization_id"`
	UserID           string `json:"user_id"`
	Role             string `json:"role"`
	OrganizationName string `json:"organization_name"`
	OrganizationSlug string `json:"organization_slug"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

type Organization struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type OrganizationMember struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	UserID         string `json:"user_id"`
	Role           string `json:"role"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type OrganizationMemberWithUser struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	UserID         string `json:"user_id"`
	Role           string `json:"role"`
	Email          string `json:"email"`
	FullName       string `json:"full_name"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type Project struct {
	ID             string  `json:"id"`
	OrganizationID string  `json:"organization_id"`
	Slug           string  `json:"slug"`
	Name           string  `json:"name"`
	Description    string  `json:"description"`
	CreatedBy      string  `json:"created_by"`
	ArchivedAt     *string `json:"archived_at"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

type Environment struct {
	ID        string  `json:"id"`
	ProjectID string  `json:"project_id"`
	Slug      string  `json:"slug"`
	Name      string  `json:"name"`
	CreatedBy string  `json:"created_by"`
	ArchivedAt *string `json:"archived_at"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Secret struct {
	ID             string  `json:"id"`
	ProjectID      string  `json:"project_id"`
	EnvironmentID  string  `json:"environment_id"`
	Key            string  `json:"key"`
	Description    string  `json:"description"`
	LatestVersion  int32   `json:"latest_version"`
	CreatedBy      string  `json:"created_by"`
	ArchivedAt     *string `json:"archived_at"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

type SecretVersion struct {
	ID         string `json:"id"`
	SecretID   string `json:"secret_id"`
	Version    int32  `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	KeyVersion int32  `json:"key_version"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
}

type APIToken struct {
	ID             string  `json:"id"`
	OrganizationID string  `json:"organization_id"`
	ProjectID      *string `json:"project_id"`
	Name           string  `json:"name"`
	TokenPrefix    string  `json:"token_prefix"`
	Role           string  `json:"role"`
	CreatedBy      string  `json:"created_by"`
	LastUsedAt     *string `json:"last_used_at"`
	ExpiresAt      *string `json:"expires_at"`
	RevokedAt      *string `json:"revoked_at"`
	CreatedAt      string  `json:"created_at"`
}

type RefreshToken struct {
	ID           string  `json:"id"`
	UserID       string  `json:"user_id"`
	TokenHash    []byte  `json:"token_hash"`
	FamilyID     string  `json:"family_id"`
	ReplacedByID *string `json:"replaced_by_id"`
	UserAgent    string  `json:"user_agent"`
	IPAddress    *string `json:"ip_address"`
	ExpiresAt    string  `json:"expires_at"`
	RevokedAt    *string `json:"revoked_at"`
	CreatedAt    string  `json:"created_at"`
}

type AuditLog struct {
	ID             int64              `json:"id"`
	OrganizationID *string            `json:"organization_id"`
	ActorUserID    *string            `json:"actor_user_id"`
	Action         string             `json:"action"`
	ResourceType   string             `json:"resource_type"`
	ResourceID     *string            `json:"resource_id"`
	ProjectID      *string            `json:"project_id"`
	EnvironmentID  *string            `json:"environment_id"`
	RequestID      string             `json:"request_id"`
	IPAddress      *string            `json:"ip_address"`
	UserAgent      string             `json:"user_agent"`
	Metadata       map[string]any     `json:"metadata"`
	CreatedAt      string             `json:"created_at"`
}

func parseTime(s string) time.Time {
	t, _ := time.Parse("2006-01-02 15:04:05.999999-07", s)
	return t
}
