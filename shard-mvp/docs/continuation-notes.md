# SHARD MVP Continuation Notes

## Current backend contract

- HTTP entrypoint: `backend/cmd/api`
- Seed entrypoint: `backend/cmd/seed`
- Migrations: `backend/migrations`
- Query source: `backend/queries`
- Service boundaries:
  - `internal/auth`: registration, login, refresh rotation, logout, password hashing, JWTs
  - `internal/orgs`: organization bootstrap, membership listing, invites, role assignment
  - `internal/projects`: project creation, listing, updates
  - `internal/environments`: environment creation and listing
  - `internal/secrets`: metadata, versioning, encryption, reveal, soft delete
  - `internal/tokens`: service token issuance, list, revoke
  - `internal/audit`: audit writes and org-scoped listing

## Security-critical modules

- `backend/internal/crypto/service.go`
- `backend/internal/auth/passwords.go`
- `backend/internal/auth/tokens.go`
- `backend/internal/rbac/rbac.go`
- `backend/internal/http/server.go`

Any new feature that touches secret material, token issuance, or privilege checks should be routed through these modules rather than duplicating logic.

## Known MVP limitations

- Service tokens are lifecycle-managed and accepted as machine-auth credentials on API endpoints with org/project scoping.
- Refresh token replay detection now revokes the entire token family on suspicious reuse (token used after being rotated).
- Secret listing is eager within an environment; pagination and filtering are next-step improvements.
- Local Docker development assumes images and language dependencies can be pulled at build time.
- `sqlc` query files are present as the source of truth, but generated code is hand-maintained in `internal/db/sqlc` until the tool is run in a Go-capable environment.
- Rate limiting is applied to: login, refresh, secret reveal, secret create/rotate, and token creation.

## Recommended next steps

1. ~~Add refresh token family replay response and family-wide revocation.~~ (DONE)
2. Add membership lifecycle support for acceptance, removal, and suspension.
3. Run `sqlc generate`, `go test ./...`, and commit the resulting generated code and `go.sum` once a Go toolchain is available.
