package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	"github.com/shardhq/shard-mvp/backend/internal/environments"
	"github.com/shardhq/shard-mvp/backend/internal/middleware"
	"github.com/shardhq/shard-mvp/backend/internal/orgs"
	"github.com/shardhq/shard-mvp/backend/internal/projects"
	"github.com/shardhq/shard-mvp/backend/internal/secrets"
	"github.com/shardhq/shard-mvp/backend/internal/tokens"
)

type Server struct {
	logger            *slog.Logger
	auth              *auth.Service
	orgs              *orgs.Service
	projects          *projects.Service
	environments      *environments.Service
	secrets           *secrets.Service
	audit             *audit.Service
	queries           *sqlc.Queries
	tokens            *tokens.Service
	tokenManager      *auth.TokenManager
	refreshCookieName string
	refreshTokenTTL   time.Duration
	cookieSecure      bool
}

func NewServer(
	logger *slog.Logger,
	authService *auth.Service,
	queries *sqlc.Queries,
	orgService *orgs.Service,
	projectService *projects.Service,
	environmentService *environments.Service,
	secretService *secrets.Service,
	auditService *audit.Service,
	tokenService *tokens.Service,
	tokenManager *auth.TokenManager,
	refreshCookieName string,
	refreshTokenTTL time.Duration,
	cookieSecure bool,
	frontendOrigin string,
) http.Handler {
	server := &Server{
		logger:            logger,
		auth:              authService,
		orgs:              orgService,
		projects:          projectService,
		environments:      environmentService,
		secrets:           secretService,
		audit:             auditService,
		queries:           queries,
		tokens:            tokenService,
		tokenManager:      tokenManager,
		refreshCookieName: refreshCookieName,
		refreshTokenTTL:   refreshTokenTTL,
		cookieSecure:      cookieSecure,
	}

	mux := http.NewServeMux()
	protected := func(handler http.HandlerFunc) http.Handler {
		return middleware.Authenticate(tokenManager, queries, handler)
	}

	mux.HandleFunc("GET /healthz", server.handleHealth)
	mux.HandleFunc("POST /v1/auth/register", server.handleRegister)
	mux.HandleFunc("POST /v1/auth/login", server.handleLogin)
	mux.HandleFunc("POST /v1/auth/refresh", server.handleRefresh)
	mux.HandleFunc("POST /v1/auth/logout", server.handleLogout)

	mux.Handle("GET /v1/me", protected(server.handleMe))
	mux.Handle("POST /v1/orgs", protected(server.handleCreateOrg))
	mux.Handle("POST /v1/orgs/{orgID}/members/invite", protected(server.handleInviteMember))
	mux.Handle("GET /v1/orgs/{orgID}/members", protected(server.handleListMembers))
	mux.Handle("PATCH /v1/orgs/{orgID}/members/{memberID}", protected(server.handleUpdateMemberRole))
	mux.Handle("POST /v1/orgs/{orgID}/projects", protected(server.handleCreateProject))
	mux.Handle("GET /v1/orgs/{orgID}/projects", protected(server.handleListProjects))
	mux.Handle("PATCH /v1/projects/{projectID}", protected(server.handleUpdateProject))
	mux.Handle("POST /v1/projects/{projectID}/environments", protected(server.handleCreateEnvironment))
	mux.Handle("GET /v1/projects/{projectID}/environments", protected(server.handleListEnvironments))
	mux.Handle("POST /v1/environments/{environmentID}/secrets", protected(server.handleCreateSecret))
	mux.Handle("GET /v1/environments/{environmentID}/secrets", protected(server.handleListSecrets))
	mux.Handle("POST /v1/secrets/{secretID}/reveal", protected(server.handleRevealSecret))
	mux.Handle("GET /v1/secrets/{secretID}/versions", protected(server.handleListSecretVersions))
	mux.Handle("POST /v1/secrets/{secretID}/versions", protected(server.handleRotateSecret))
	mux.Handle("DELETE /v1/secrets/{secretID}", protected(server.handleDeleteSecret))
	mux.Handle("POST /v1/orgs/{orgID}/tokens", protected(server.handleCreateToken))
	mux.Handle("GET /v1/orgs/{orgID}/tokens", protected(server.handleListTokens))
	mux.Handle("POST /v1/tokens/{tokenID}/revoke", protected(server.handleRevokeToken))
	mux.Handle("GET /v1/orgs/{orgID}/audit", protected(server.handleListAudit))

	var handler http.Handler = mux
	handler = middleware.CORS(frontendOrigin, handler)
	handler = middleware.RequestLogger(logger, handler)
	handler = middleware.RequestID(handler)
	handler = middleware.Recover(logger, handler)
	return handler
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req auth.RegisterRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	session, err := s.auth.Register(r.Context(), actorFromRequest(r), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	s.setRefreshCookie(w, session.RefreshToken)
	WriteJSON(w, http.StatusCreated, session)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req auth.LoginRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	session, err := s.auth.Login(r.Context(), actorFromRequest(r), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	s.setRefreshCookie(w, session.RefreshToken)
	WriteJSON(w, http.StatusOK, session)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie(s.refreshCookieName)
	rawToken := ""
	if cookie != nil {
		rawToken = cookie.Value
	}
	session, err := s.auth.Refresh(r.Context(), actorFromRequest(r), rawToken)
	if err != nil {
		WriteError(w, err)
		return
	}
	s.setRefreshCookie(w, session.RefreshToken)
	WriteJSON(w, http.StatusOK, session)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie(s.refreshCookieName)
	rawToken := ""
	if cookie != nil {
		rawToken = cookie.Value
	}
	if err := s.auth.Logout(r.Context(), rawToken); err != nil {
		WriteError(w, err)
		return
	}
	s.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	session, err := s.auth.Me(r.Context(), actorFromRequest(r))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, session)
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	var req orgs.CreateOrganizationRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	org, err := s.orgs.CreateOrganization(r.Context(), actorFromRequest(r), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, org)
}

func (s *Server) handleInviteMember(w http.ResponseWriter, r *http.Request) {
	var req orgs.InviteMemberRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	member, err := s.orgs.InviteMember(r.Context(), actorFromRequest(r), r.PathValue("orgID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, member)
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	members, err := s.orgs.ListMembers(r.Context(), actorFromRequest(r), r.PathValue("orgID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": members})
}

func (s *Server) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	var req orgs.UpdateMemberRoleRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	member, err := s.orgs.AssignRole(r.Context(), actorFromRequest(r), r.PathValue("orgID"), r.PathValue("memberID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, member)
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req projects.CreateProjectRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	project, err := s.projects.Create(r.Context(), actorFromRequest(r), r.PathValue("orgID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, project)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	items, err := s.projects.List(r.Context(), actorFromRequest(r), r.PathValue("orgID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	var req projects.UpdateProjectRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	project, err := s.projects.Update(r.Context(), actorFromRequest(r), r.PathValue("projectID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, project)
}

func (s *Server) handleCreateEnvironment(w http.ResponseWriter, r *http.Request) {
	var req environments.CreateEnvironmentRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	environment, err := s.environments.Create(r.Context(), actorFromRequest(r), r.PathValue("projectID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, environment)
}

func (s *Server) handleListEnvironments(w http.ResponseWriter, r *http.Request) {
	items, err := s.environments.List(r.Context(), actorFromRequest(r), r.PathValue("projectID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	var req secrets.CreateSecretRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	secret, err := s.secrets.Create(r.Context(), actorFromRequest(r), r.PathValue("environmentID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, secret)
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	items, err := s.secrets.List(r.Context(), actorFromRequest(r), r.PathValue("environmentID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRevealSecret(w http.ResponseWriter, r *http.Request) {
	item, err := s.secrets.Reveal(r.Context(), actorFromRequest(r), r.PathValue("secretID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, item)
}

func (s *Server) handleListSecretVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := s.secrets.ListVersions(r.Context(), actorFromRequest(r), r.PathValue("secretID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": versions})
}

func (s *Server) handleRotateSecret(w http.ResponseWriter, r *http.Request) {
	var req secrets.RotateSecretRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	item, err := s.secrets.Rotate(r.Context(), actorFromRequest(r), r.PathValue("secretID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, item)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	if err := s.secrets.Delete(r.Context(), actorFromRequest(r), r.PathValue("secretID")); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req tokens.CreateTokenRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, NewError(http.StatusBadRequest, "invalid_json", "invalid request body", err))
		return
	}
	item, err := s.tokens.Create(r.Context(), actorFromRequest(r), r.PathValue("orgID"), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, item)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	items, err := s.tokens.List(r.Context(), actorFromRequest(r), r.PathValue("orgID"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.tokens.Revoke(r.Context(), actorFromRequest(r), r.PathValue("tokenID")); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.audit.ListForActor(r.Context(), s.queries, actorFromRequest(r), r.PathValue("orgID"), int32(limit))
	if err != nil {
		WriteError(w, err)
		return
	}
	responseItems := make([]auditLogResponse, 0, len(items))
	for _, item := range items {
		responseItems = append(responseItems, newAuditLogResponse(item))
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": responseItems})
}

func actorFromRequest(r *http.Request) audit.Actor {
	actor := audit.Actor{
		RequestID: middleware.RequestIDFromContext(r.Context()),
		IPAddress: middleware.ClientIP(r),
		UserAgent: r.UserAgent(),
	}
	if principal, ok := middleware.PrincipalFromContext(r.Context()); ok {
		actor.UserID = principal.UserID
		actor.Email = principal.Email
		if principal.RequestID != "" {
			actor.RequestID = principal.RequestID
		}
		if principal.IPAddress != "" {
			actor.IPAddress = principal.IPAddress
		}
		if principal.UserAgent != "" {
			actor.UserAgent = principal.UserAgent
		}
		if principal.IsServiceToken {
			actor.TokenID = principal.TokenID
			actor.TokenRole = principal.TokenRole
		}
	}
	return actor
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.refreshCookieName,
		Value:    value,
		Path:     "/v1/auth",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(s.refreshTokenTTL),
	})
}

func (s *Server) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.refreshCookieName,
		Value:    "",
		Path:     "/v1/auth",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

type auditLogResponse struct {
	ID             int64          `json:"id"`
	OrganizationID *string        `json:"organization_id,omitempty"`
	ActorUserID    *string        `json:"actor_user_id,omitempty"`
	Action         string         `json:"action"`
	ResourceType   string         `json:"resource_type"`
	ResourceID     *string        `json:"resource_id,omitempty"`
	ProjectID      *string        `json:"project_id,omitempty"`
	EnvironmentID  *string        `json:"environment_id,omitempty"`
	RequestID      string         `json:"request_id"`
	IPAddress      *string        `json:"ip_address,omitempty"`
	UserAgent      string         `json:"user_agent"`
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
}

func newAuditLogResponse(item sqlc.AuditLog) auditLogResponse {
	metadata := map[string]any{}
	if len(item.Metadata) > 0 {
		_ = json.Unmarshal(item.Metadata, &metadata)
	}
	return auditLogResponse{
		ID:             item.ID,
		OrganizationID: item.OrganizationID,
		ActorUserID:    item.ActorUserID,
		Action:         item.Action,
		ResourceType:   item.ResourceType,
		ResourceID:     item.ResourceID,
		ProjectID:      item.ProjectID,
		EnvironmentID:  item.EnvironmentID,
		RequestID:      item.RequestID,
		IPAddress:      item.IPAddress,
		UserAgent:      item.UserAgent,
		Metadata:       metadata,
		CreatedAt:      item.CreatedAt,
	}
}
