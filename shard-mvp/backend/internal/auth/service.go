package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/middleware"
)

type Service struct {
	pool               *pgxpool.Pool
	queries            *sqlc.Queries
	passwords          *PasswordManager
	tokens             *TokenManager
	audit              *audit.Service
	limiter            *middleware.Limiter
	loginRateLimit     int64
	sensitiveRateLimit int64
}

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	FullName string `json:"full_name"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type Session struct {
	AccessToken          string                `json:"access_token"`
	AccessTokenExpiresAt time.Time             `json:"access_token_expires_at"`
	RefreshToken         string                `json:"-"`
	User                 SessionUser           `json:"user"`
	Memberships          []sqlc.UserMembership `json:"memberships"`
}

type SessionUser struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	FullName  string    `json:"full_name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, passwords *PasswordManager, tokens *TokenManager, auditService *audit.Service, limiter *middleware.Limiter, loginRateLimit, sensitiveRateLimit int64) *Service {
	return &Service{
		pool:               pool,
		queries:            queries,
		passwords:          passwords,
		tokens:             tokens,
		audit:              auditService,
		limiter:            limiter,
		loginRateLimit:     loginRateLimit,
		sensitiveRateLimit: sensitiveRateLimit,
	}
}

func (s *Service) Register(ctx context.Context, actor audit.Actor, req RegisterRequest) (Session, error) {
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.FullName = strings.TrimSpace(req.FullName)

	if req.Email == "" {
		return Session{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "email is required", nil)
	}
	if len(req.Password) < 12 {
		return Session{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "password must be at least 12 characters", nil)
	}
	if req.FullName == "" {
		return Session{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "full_name is required", nil)
	}

	passwordHash, err := s.passwords.Hash(req.Password)
	if err != nil {
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "password_hash_failed", "failed to secure password", err)
	}

	var user sqlc.User
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		created, err := q.CreateUser(ctx, req.Email, passwordHash, req.FullName)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "email_in_use", "email is already registered", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "user_create_failed", "failed to create user", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			ActorUserID:  created.ID,
			Action:       "auth.register",
			ResourceType: "user",
			ResourceID:   created.ID,
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		user = created
		return nil
	}); err != nil {
		return Session{}, err
	}

	return s.startSession(ctx, actor, user, "auth.login")
}

func (s *Service) Login(ctx context.Context, actor audit.Actor, req LoginRequest) (Session, error) {
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Email == "" {
		return Session{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "email is required", nil)
	}
	if req.Password == "" {
		return Session{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "password is required", nil)
	}
	if err := s.limit(ctx, "login:"+req.Email+":"+actor.IPAddress, s.loginRateLimit); err != nil {
		return Session{}, err
	}

	user, err := s.queries.GetUserByEmail(ctx, req.Email)
	if err != nil {
		_ = s.writeFailedLogin(ctx, actor, req.Email)
		if db.IsNotFound(err) {
			return Session{}, httpapi.NewError(http.StatusUnauthorized, "invalid_credentials", "invalid credentials", nil)
		}
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "user_lookup_failed", "failed to authenticate", err)
	}

	valid, err := s.passwords.Verify(user.PasswordHash, req.Password)
	if err != nil {
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "password_verify_failed", "failed to authenticate", err)
	}
	if !valid {
		_ = s.writeFailedLogin(ctx, actor, req.Email)
		return Session{}, httpapi.NewError(http.StatusUnauthorized, "invalid_credentials", "invalid credentials", nil)
	}

	return s.startSession(ctx, actor, user, "auth.login")
}

func (s *Service) Refresh(ctx context.Context, actor audit.Actor, rawToken string) (Session, error) {
	if rawToken == "" {
		return Session{}, httpapi.NewError(http.StatusUnauthorized, "missing_refresh_token", "refresh token missing", nil)
	}
	if err := s.limit(ctx, "refresh:"+actor.IPAddress, s.sensitiveRateLimit); err != nil {
		return Session{}, err
	}

	var session Session
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		current, err := q.GetRefreshTokenByHash(ctx, HashOpaqueToken(rawToken))
		if err != nil {
			if db.IsNotFound(err) {
				return httpapi.NewError(http.StatusUnauthorized, "invalid_refresh_token", "invalid refresh token", nil)
			}
			return httpapi.NewError(http.StatusInternalServerError, "refresh_lookup_failed", "failed to refresh session", err)
		}
		if current.RevokedAt != nil || time.Now().UTC().After(current.ExpiresAt) {
			return httpapi.NewError(http.StatusUnauthorized, "invalid_refresh_token", "invalid refresh token", nil)
		}

		// Replay detection: if this token was already replaced by a newer token,
		// it's a potential replay attack. Revoke the entire token family as a
		// security precaution and reject the request.
		if current.ReplacedByID != nil && *current.ReplacedByID != "" {
			if revokeErr := q.RevokeRefreshTokenFamily(ctx, current.FamilyID); revokeErr != nil {
				// Log but don't block - the token is already invalid
				_ = s.audit.Write(ctx, q, actor, audit.Entry{
					Action:       "auth.refresh_replay_detected",
					ResourceType: "refresh_token",
					ResourceID:   current.ID,
					Metadata: map[string]any{
						"family_id": current.FamilyID,
						"replaced_by": *current.ReplacedByID,
					},
				})
			}
			return httpapi.NewError(http.StatusUnauthorized, "token_replayed", "refresh token has been rotated, possible replay attack", nil)
		}

		raw, hash, expiresAt, err := s.tokens.RotateRefreshToken(current.FamilyID)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "refresh_issue_failed", "failed to mint refresh token", err)
		}

		next, err := q.CreateRefreshToken(ctx, current.UserID, hash, current.FamilyID, actor.UserAgent, actor.IPAddress, expiresAt)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "refresh_create_failed", "failed to refresh session", err)
		}
		if err := q.RevokeRefreshToken(ctx, current.ID, next.ID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "refresh_revoke_failed", "failed to rotate refresh token", err)
		}

		user, err := q.GetUserByID(ctx, current.UserID)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "user_lookup_failed", "failed to load session", err)
		}
		memberships, err := q.ListMembershipsByUser(ctx, user.ID)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "memberships_lookup_failed", "failed to load memberships", err)
		}
		accessToken, accessExpiresAt, err := s.tokens.IssueAccessToken(user.ID, user.Email)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "access_issue_failed", "failed to issue access token", err)
		}

		session = Session{
			AccessToken:          accessToken,
			AccessTokenExpiresAt: accessExpiresAt,
			RefreshToken:         raw,
			User:                 toSessionUser(user),
			Memberships:          memberships,
		}
		return nil
	}); err != nil {
		return Session{}, err
	}

	return session, nil
}

func (s *Service) Logout(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	if err := s.queries.RevokeRefreshTokenByHash(ctx, HashOpaqueToken(rawToken)); err != nil {
		return httpapi.NewError(http.StatusInternalServerError, "logout_failed", "failed to revoke refresh token", err)
	}
	return nil
}

func (s *Service) Me(ctx context.Context, actor audit.Actor) (Session, error) {
	user, err := s.queries.GetUserByID(ctx, actor.UserID)
	if err != nil {
		if db.IsNotFound(err) {
			return Session{}, httpapi.NewError(http.StatusNotFound, "user_not_found", "user not found", err)
		}
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "user_lookup_failed", "failed to load user", err)
	}
	memberships, err := s.queries.ListMembershipsByUser(ctx, user.ID)
	if err != nil {
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "memberships_lookup_failed", "failed to load memberships", err)
	}

	return Session{
		User:        toSessionUser(user),
		Memberships: memberships,
	}, nil
}

func (s *Service) startSession(ctx context.Context, actor audit.Actor, user sqlc.User, auditAction string) (Session, error) {
	rawToken, hash, familyID, expiresAt, err := s.tokens.NewRefreshToken()
	if err != nil {
		return Session{}, httpapi.NewError(http.StatusInternalServerError, "refresh_issue_failed", "failed to mint refresh token", err)
	}

	var session Session
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		if _, err := q.CreateRefreshToken(ctx, user.ID, hash, familyID, actor.UserAgent, actor.IPAddress, expiresAt); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "refresh_store_failed", "failed to start session", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			ActorUserID:  user.ID,
			Action:       auditAction,
			ResourceType: "user",
			ResourceID:   user.ID,
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		memberships, err := q.ListMembershipsByUser(ctx, user.ID)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "memberships_lookup_failed", "failed to load memberships", err)
		}
		accessToken, accessExpiresAt, err := s.tokens.IssueAccessToken(user.ID, user.Email)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "access_issue_failed", "failed to issue access token", err)
		}

		session = Session{
			AccessToken:          accessToken,
			AccessTokenExpiresAt: accessExpiresAt,
			RefreshToken:         rawToken,
			User:                 toSessionUser(user),
			Memberships:          memberships,
		}
		return nil
	}); err != nil {
		return Session{}, err
	}

	return session, nil
}

func (s *Service) limit(ctx context.Context, key string, limit int64) error {
	allowed, err := s.limiter.Allow(ctx, key, limit, time.Minute)
	if err != nil {
		return httpapi.NewError(http.StatusServiceUnavailable, "rate_limit_unavailable", "rate limiter unavailable", err)
	}
	if !allowed {
		return httpapi.NewError(http.StatusTooManyRequests, "rate_limited", "too many requests", nil)
	}
	return nil
}

func (s *Service) writeFailedLogin(ctx context.Context, actor audit.Actor, email string) error {
	return s.audit.Write(ctx, s.queries, actor, audit.Entry{
		Action:       "auth.login_failed",
		ResourceType: "user",
		Metadata: map[string]any{
			"email": email,
		},
	})
}

func toSessionUser(user sqlc.User) SessionUser {
	return SessionUser{
		ID:        user.ID,
		Email:     user.Email,
		FullName:  user.FullName,
		CreatedAt: user.CreatedAt,
		UpdatedAt: user.UpdatedAt,
	}
}
