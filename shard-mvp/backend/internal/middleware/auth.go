package middleware

import (
	"net/http"
	"strings"

	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
)

func Authenticate(tokens *auth.TokenManager, queries *sqlc.Queries, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header == "" {
			httpapi.WriteError(w, httpapi.NewError(http.StatusUnauthorized, "authorization_required", "authorization required", nil))
			return
		}

		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			httpapi.WriteError(w, httpapi.NewError(http.StatusUnauthorized, "invalid_authorization_header", "invalid authorization header", nil))
			return
		}

		rawToken := parts[1]

		if strings.HasPrefix(rawToken, auth.ServiceTokenPrefix) {
			claims, err := tokens.ValidateServiceToken(r.Context(), rawToken, queries)
			if err != nil {
				code := "invalid_service_token"
				if err == auth.ErrServiceTokenExpired {
					code = "service_token_expired"
				} else if err == auth.ErrServiceTokenRevoked {
					code = "service_token_revoked"
				}
				httpapi.WriteError(w, httpapi.NewError(http.StatusUnauthorized, code, "service token validation failed", err))
				return
			}
			principal := Principal{
				RequestID:      RequestIDFromContext(r.Context()),
				IPAddress:      ClientIP(r),
				UserAgent:      r.UserAgent(),
				IsServiceToken: true,
				TokenID:        claims.TokenID,
				TokenRole:      claims.Role,
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
			return
		}

		claims, err := tokens.ParseAccessToken(rawToken)
		if err != nil {
			httpapi.WriteError(w, httpapi.NewError(http.StatusUnauthorized, "invalid_access_token", "invalid access token", err))
			return
		}

		principal := Principal{
			UserID:    claims.Subject,
			Email:     claims.Email,
			RequestID: RequestIDFromContext(r.Context()),
			IPAddress: ClientIP(r),
			UserAgent: r.UserAgent(),
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
	})
}

func CORS(frontendOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == frontendOrigin {
			w.Header().Set("Access-Control-Allow-Origin", frontendOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
