# shard-mvp — Agent Guide

This is the **runnable MVP** of SHARD. This document is for any engineer or coding agent implementing features, fixing bugs, or extending the system. Read the root `AGENT_GUIDE.md` first for high-level context.

---

## Project Purpose

shard-mvp is a self-contained secrets management control plane for small teams. It provides:

- User authentication (email + password)
- Organization-level multi-tenancy
- Project and environment hierarchy
- Encrypted secret storage with versioned rotation
- Service tokens for machine access
- Audit logging for all sensitive operations
- Role-based access control (owner, admin, developer, viewer)

The stack: **Go API** + **React/TypeScript frontend** + **PostgreSQL** + **Redis** + **Docker Compose**.

---

## Architecture

### System diagram

```
Browser / CLI
    |
[Frontend] React 18 + TypeScript + Vite
    |  http (REST API)
[Backend] Go + pgx + chi-mux
    |           |
  PostgreSQL   Redis
  (data +      (rate limiting,
  ciphertext)   session cache)
```

### Package map

```
backend/internal/
|- auth/          # User auth: passwords (Argon2id), JWT access tokens, rotating refresh tokens
|- crypto/        # AES-256-GCM encryption/decryption of secret values
|- rbac/          # Centralized role × action permission checks
|- audit/         # Append-only audit log writer
|- secrets/       # Secret lifecycle: create, rotate, reveal, delete
|- orgs/          # Organization CRUD + membership management
|- projects/      # Project CRUD
|- environments/  # Environment CRUD
|- tokens/        # Service token lifecycle (create, list, revoke)
|- http/           # HTTP server + handlers (thin; delegates to services)
|- middleware/     # Auth middleware, rate limiter, request ID
|- db/             # pgx pool, sqlc queries, migration runner
|- config/         # Environment variable loading
|- logger/         # Structured JSON logger

backend/cmd/
|- api/           # API server entry point
|- seed/          # Development seed (creates test data)

backend/migrations/
|- 001_initial_schema.sql   # All tables, indexes, constraints, seed data

backend/queries/
|- users.sql, organizations.sql, projects.sql, environments.sql
|- secrets.sql, tokens.sql, refresh_tokens.sql, audit.sql
  (sqlc query definitions — run `sqlc generate` to regenerate models)

frontend/src/
|- api/           # Typed fetch client (client.ts + shard.ts)
|- app/           # App bootstrap + React Router
|- pages/         # Route-level page components (11 pages)
|- components/ui/ # Reusable UI primitives (Button, Card, Table, etc.)
|- features/      # Feature-specific components (auth, layout, secrets)
|- hooks/         # useAuth, useAsyncData, useOrganizationScope
|- lib/           # Formatting, RBAC helpers, localStorage utils
|- types/         # TypeScript type definitions
|- styles/        # Plain CSS with CSS variables (no Tailwind)

cli/ (separate Go module: github.com/shardhq/shard-mvp/cli)
|- cmd/shard/     # Entry point
|- internal/
|   |- api/       # Typed HTTP client + API types
|   |- authcmds/  # auth login, logout, status (wired to API)
|   |- orgcmds/   # org list, switch
|   |- projectcmds/  # project list, env list
|   |- secretscmds/   # secrets list, reveal, set, delete
|   |- tokenscmds/    # tokens list, create, revoke
|   |- auditcmds/     # audit list
|   |- config/    # Credentials file + config file loading
```

---

## How to Run

### Prerequisites

- Docker with Compose plugin (`docker compose`)
- For local development outside containers: Go 1.23+, Node.js 22+, PostgreSQL 16+, Redis 7+

### Startup

```bash
cd shard-mvp

# Create .env files from examples and generate fresh keys
./scripts/bootstrap-env.sh

# Start everything (PostgreSQL → Redis → Backend → Frontend)
make up

# Seed dev data (test user: owner@example.com / ChangeThisPassword123!)
make seed

# Verify all services are healthy
make health
```

### Service URLs

| Service | URL |
|---------|-----|
| Frontend UI | http://localhost:5173 |
| Backend API | http://localhost:8080 |
| Health check | http://localhost:8080/healthz |
| PostgreSQL | localhost:5432 (user: shard, db: shard) |
| Redis | localhost:6379 |

### Common commands

```bash
make up          # Start all services (builds if needed)
make down        # Stop all services
make logs        # Tail all logs
make logs-backend  # Tail backend logs only
make seed        # Seed database
make test        # Run backend unit tests
make test-crypto # Run crypto tests only
make test-auth   # Run auth tests only
make test-rbac   # Run RBAC tests only
make lint        # Run golangci-lint on backend
make health      # Check health of all services
make ps          # Show running containers
make clean       # Stop + remove volumes (DESTRUCTIVE)
make reset-seed  # clean + up + seed (DESTRUCTIVE)
```

### Running tests

```bash
# Unit tests (no external deps — runs in container)
docker compose exec backend go test -v ./internal/...

# Integration tests (requires postgres + redis)
cd shard-mvp && ./scripts/run-integration-tests.sh

# Frontend
cd frontend && npm install && npm run lint && npm run build
```

---

## Coding Rules

### Never do these things

| Rule | Why |
|------|-----|
| Never log secret values, tokens, keys, or passwords | Structured logger must never output sensitive data |
| Never bypass RBAC checks | Authorization must be centralized in `internal/rbac` |
| Never store plaintext secret values | All writes must go through `internal/crypto` |
| Never put secret values in audit metadata | Audit logs must never contain plaintext secrets |
| Never commit real `.env` files | Use `.env.example` as template; generated keys must not reach git |
| Never disable golangci-lint rules without comment | Static analysis catches real bugs |

### Must do these things

| Rule | Where |
|------|-------|
| Add RBAC check for every new endpoint | Service layer via `rbac.Check(role, action)` |
| Audit log every sensitive operation | Service layer via `audit.Write()` |
| Return typed errors | Use `httpapi.NewError()` with code + public message |
| Use `httpapi.WriteJSON()` for responses | Never write raw JSON in handlers |
| Run `gofmt` on Go code before committing | Enforced by CI |
| Add tests for auth, crypto, RBAC | Unit tests in each package |

---

## Key Package Responsibilities

### `internal/auth` — Authentication Only

Handles: password hashing (Argon2id), JWT access token issuance/validation, refresh token rotation.

Does **not** handle: authorization. Do not add permission checks here.

Key types: `LoginRequest`, `RegisterRequest`, `Session`, `TokenManager`.

### `internal/crypto` — Encryption Only

Handles: AES-256-GCM encrypt/decrypt of secret values. Key validation on startup.

Does **not** handle: key derivation, key rotation, envelope encryption.

Key types: `Service` (Encrypt, Decrypt), `SecretInput`, `EncryptedSecret`.

The `Encrypt` method uses AAD = `secret:{id}:v{version}` to bind ciphertext to its identity.

### `internal/rbac` — Authorization Only

Handles: role × action permission matrix. `Check(role, action)` returns error if not permitted.

Does **not** handle: database access, token validation.

Roles (in order of privilege): `owner > admin > developer > viewer`.

Actions: 19 defined actions covering org, project, environment, secret, token, and audit operations.

### `internal/audit` — Audit Logging Only

Handles: append-only audit log writes.

Does **not** handle: enforcement. All sensitive operations must call `audit.Write()`.

Key type: `Entry` with Actor, Action, ResourceType, ResourceID, OrganizationID, ProjectID, Metadata.

### `internal/secrets` — Secrets Lifecycle

Orchestrates: creation (encrypts value, stores metadata + ciphertext), rotation (creates new version), reveal (decrypts, logs event), deletion (soft-delete via `archived_at`).

Calls: `internal/crypto` for encryption, `internal/audit` for logging, `internal/rbac` for authorization.

### `internal/http/server.go` — Thin HTTP Layer

HTTP handlers delegate to service packages. The handler layer does **not** contain business logic. If you find business logic in a handler, it should move to the service layer.

Pattern for new endpoints:
```go
mux.Handle("METHOD /v1/path", protected(server.handleSomething))

func (s *Server) handleSomething(w http.ResponseWriter, r *http.Request) {
    actor := middleware.PrincipalFromContext(r.Context())
    var req SomeRequest
    if err := DecodeJSON(r, &req); err != nil {
        WriteError(w, NewError(http.StatusBadRequest, "invalid_json", ...))
        return
    }
    result, err := s.someService.DoThing(r.Context(), actor, req)
    if err != nil {
        WriteError(w, err)
        return
    }
    WriteJSON(w, http.StatusOK, result)
}
```

### `internal/middleware/auth.go` — Request Authentication

Extracts the JWT access token from the `Authorization: Bearer` header, validates it, and attaches the `Principal` to the request context. All routes wrapped with `protected()` require a valid access token.

Service tokens (`shd_st_` prefix) are parsed but the middleware only validates user JWTs — service token handling is noted as a gap in KNOWN_GAPS.md.

---

## Database

### Schema

The schema lives in `migrations/001_initial_schema.sql` and runs automatically on backend startup (`SHARD_AUTO_MIGRATE=true`).

Tables:

| Table | Purpose |
|-------|---------|
| `users` | User accounts with Argon2id password hash |
| `organizations` | Top-level tenant |
| `organization_members` | User ↔ org membership with role |
| `invitations` | Pending org invitations |
| `projects` | Organization resource grouping |
| `environments` | Project sub-resource (e.g., production, staging) |
| `secrets` | Secret metadata (key, description, latest version) |
| `secret_versions` | Per-version ciphertext and metadata |
| `refresh_tokens` | User refresh tokens with family tracking |
| `api_tokens` | Service tokens with hashed prefix |
| `audit_logs` | Append-only action log |

### sqlc

Query definitions live in `queries/*.sql`. Run `sqlc generate` in the `backend/` directory to regenerate `internal/db/sqlc/models.go` and the query methods. Currently the queries are written inline in Go (in `db/sqlc/*.go`) rather than generated — the `.sql` files serve as documentation of intent. The `sqlc.yaml` is configured and the `queries/` directory exists.

### Seed data

`cmd/seed/main.go` creates a test organization, project, environments, and a test secret. The seed runs after migrations and is safe to re-run (uses `ON CONFLICT DO NOTHING`).

Test credentials: `owner@example.com` / `ChangeThisPassword123!`

---

## Frontend

### Stack

- React 19 + TypeScript + Vite 6
- Plain CSS with CSS variables (no Tailwind, no CSS-in-JS)
- React Router v7 for routing
- React 19's `use()` API for auth context consumption in routers

### Pages (11 total)

| Page | Route | Auth required |
|------|-------|-------------|
| Login | `/login` | No |
| Register | `/register` | No |
| Dashboard | `/` | Yes |
| Organizations | `/organizations` | Yes |
| Projects | `/:org/projects` | Yes |
| Environments | `/:org/:project/environments` | Yes |
| Secrets | `/:org/:project/:env/secrets` | Yes |
| SecretDetail | `/:org/:project/:env/secrets/:id` | Yes |
| Tokens | `/:org/tokens` | Yes |
| AuditLog | `/:org/audit` | Yes |
| Settings | `/:org/settings` | Yes |

### API client

`src/api/client.ts` is the low-level fetch wrapper. `src/api/shard.ts` provides pre-built typed fetch functions for each endpoint. All API responses are typed in `src/types/api.ts`.

### RBAC in UI

`src/lib/rbac.ts` mirrors the backend RBAC matrix for optimistic UI. Do not use this for authorization — it is only for hiding/showing UI elements. The backend is always authoritative.

---

## CLI

The CLI lives in `cli/` as a separate Go module (`github.com/shardhq/shard-mvp/cli`). It is partially implemented:

**Implemented** (wired to real API calls):
- `shard auth login` / `logout` / `status`
- `shard org list` / `switch`
- `shard project list`
- `shard env list --project <p>`
- `shard secrets list` / `reveal` / `set` / `delete`
- `shard tokens list` / `create` / `revoke`
- `shard audit list`

**Not yet implemented** (stubbed or missing):
- `shard project create` — needs backend `POST /v1/orgs/{orgID}/projects`
- `shard env create` — needs backend `POST /v1/projects/{projectID}/environments`
- `shard secrets versions` — needs backend `GET /v1/secrets/{id}/versions`
- Shell completion
- OS keychain credential storage (currently plaintext JSON file)

### Building the CLI

```bash
cd cli
go mod tidy  # Go not available in this environment — needs to be run where Go is installed
go build -o shard ./cmd/shard
```

---

## Environment Variables

All env vars are loaded by `internal/config/config.go`. Never hardcode values.

| Variable | Required | Purpose |
|---------|----------|---------|
| `SHARD_DATABASE_URL` | Yes | PostgreSQL connection string |
| `SHARD_ENCRYPTION_KEY_B64` | Yes | 32-byte base64-encoded AES-256 key |
| `SHARD_JWT_SIGNING_KEY_B64` | Yes | HMAC-SHA256 signing key (≥32 bytes) |
| `SHARD_JWT_ISSUER` | Yes | JWT issuer claim (e.g., `shard`) |
| `SHARD_JWT_ACCESS_TTL` | No | Access token TTL (default: 15m) |
| `SHARD_JWT_REFRESH_TTL` | No | Refresh token TTL (default: 14d) |
| `SHARD_PASSWORD_PEPPER` | Yes | Server-side Argon2id pepper |
| `SHARD_REDIS_ADDR` | Yes | Redis address (host:port) |
| `SHARD_REDIS_PASSWORD` | No | Redis password |
| `SHARD_REDIS_DB` | No | Redis DB number (default: 0) |
| `SHARD_LOG_LEVEL` | No | Log level (default: INFO) |
| `SHARD_HTTP_ADDR` | No | Listen address (default: `:8080`) |
| `SHARD_AUTO_MIGRATE` | No | Run migrations on startup (default: true) |
| `SHARD_LOGIN_RATE_LIMIT` | No | Login attempts per minute (default: 5) |
| `SHARD_SENSITIVE_RATE_LIMIT` | No | Reveal/set rate limit per minute (default: 10) |
| `SHARD_COOKIE_SECURE` | No | Secure cookie flag (default: false) |
| `SHARD_FRONTEND_ORIGIN` | No | Allowed CORS origin (default: http://localhost:5173) |

---

## What Not to Change Casually

| Area | Risk of changing |
|------|-----------------|
| `internal/crypto` algorithm or key format | All existing ciphertexts become unreadable |
| `internal/rbac` role hierarchy | Existing permission assignments break |
| Token signing algorithm or secret format | All issued tokens become invalid |
| `audit_logs` table schema | Historical logs become unreadable |
| `SHARD_ENCRYPTION_KEY_B64` key value | Secrets become permanently unrecoverable |

Any changes to these require: a new ADR, a migration strategy, and backward compatibility planning.

---

## Common Patterns

### Adding a new service

1. Create `internal/<domain>/service.go` with the service struct and methods
2. Add RBAC check at the top of each method: `if err := rbac.Check(actor.Role, rbac.Action...); err != nil { return ... }`
3. Add audit log on every state-changing operation: `s.audit.Write(ctx, q, actor, audit.Entry{...})`
4. Add the service to `cmd/api/main.go` and wire it into the server
5. Add handler in `internal/http/server.go`
6. Add unit tests

### Adding a new RBAC action

1. Add the action constant to `internal/rbac/rbac.go`
2. Add the permission mapping in the role matrix
3. Call `rbac.Check(role, newAction)` in the service method
4. Update `docs/rbac-matrix.md`
5. Add test cases to `internal/rbac/rbac_test.go`

### Adding a new migration

1. Create `migrations/002_your_migration_name.sql`
2. Use only `UP` migrations (no `DOWN` in MVP)
3. Document the purpose in the SQL file header comment
4. Test by starting the backend fresh: `make clean && make up && make seed`

---

## CI/CD

CI is defined in `.github/workflows/ci.yml` and runs 5 jobs:

1. **backend-unit-tests** — `go test ./internal/...`
2. **backend-lint** — `golangci-lint run` (golangci-lint v1.62.0)
3. **backend-integration-tests** — Docker compose services + integration test suite
4. **frontend-build** — `tsc --noEmit` + `vite build`
5. **frontend-lint** — ESLint

Docker images are also built for both backend and frontend on every push to main.

---

## Documentation Relationships

| Document | Location | Purpose |
|----------|---------|---------|
| AGENT_GUIDE.md (this file) | shard-mvp/ | Implementation details for shard-mvp |
| AGENT_GUIDE.md | / (root) | High-level product and monorepo context |
| CONTINUATION.md | shard-mvp/ | Continuation notes from prior development |
| CONTRIBUTING.md | shard-mvp/ | PR process, testing requirements, commit style |
| SECURITY.md | shard-mvp/ | Security policy and threat surface |
| TASKS.md | shard-mvp/ | Future work split by category |
| KNOWN_GAPS.md | shard-mvp/ | Clearly unimplemented features |
| SECURITY_ASSUMPTIONS.md | shard-mvp/ | Security boundaries and trust assumptions |
| docs/architecture.md | shard-mvp/ | Technical architecture decisions |
| docs/openapi.yaml | shard-mvp/ | API specification |
| SPEC.md | cli/ | CLI command specification |
