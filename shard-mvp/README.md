# SHARD MVP

`shard-mvp` is the first runnable implementation of SHARD. It focuses on the minimum control-plane capabilities required for a serious team secrets product: authentication, access control, encrypted secret storage, versioning, service tokens, and audit logging.

## MVP scope

Included:

- user registration and login
- organization bootstrap
- role-based access control with `owner`, `admin`, `developer`, and `viewer`
- projects and environments
- secret creation and versioned rotation
- secret reveal through the API
- audit logging for sensitive actions
- service token creation and revocation
- PostgreSQL persistence
- Redis-backed rate limiting support
- local Docker Compose development

Excluded for now:

- SSO and external identity providers
- directory sync and provisioning
- customer-managed KMS integration
- approval workflows and break-glass access
- CLI tooling and agent-side secret injection
- advanced tenancy, retention, and compliance controls

## Prerequisites

- Docker with Compose plugin (`docker compose`)
- For local development outside containers: Go 1.23+ and Node.js 22+

## Quick start

```bash
# 1. Bootstrap environment files and generate keys
./scripts/bootstrap-env.sh

# 2. Start all services (builds containers, runs migrations automatically)
make up

# 3. Seed development data
make seed

# 4. Open the UI
open http://localhost:5173
```

Login credentials after seeding:

- **Email**: `owner@example.com`
- **Password**: `ChangeThisPassword123!`

## Common commands

| Command | Description |
|---------|-------------|
| `make up` | Start all services (builds if needed) |
| `make down` | Stop all services |
| `make logs` | Tail logs from all services |
| `make logs-backend` | Tail backend logs only |
| `make seed` | Seed database with dev data |
| `make test` | Run backend unit tests |
| `make health` | Check health of all services |
| `make ps` | Show running containers |
| `make reset-seed` | Full reset and reseed (DESTRUCTIVE) |

See `make help` for the full list.

## Service endpoints

| Service | URL |
|---------|-----|
| Frontend UI | http://localhost:5173 |
| Backend API | http://localhost:8080 |
| Backend health | http://localhost:8080/healthz |
| PostgreSQL | localhost:5432 |
| Redis | localhost:6379 |

## Startup order

The stack starts in this order:

1. **PostgreSQL** — waits for health check
2. **Redis** — waits for health check
3. **Backend** — auto-runs migrations on startup (`SHARD_AUTO_MIGRATE=true`), then serves API
4. **Frontend** — waits for backend health, then serves UI with hot reload

## Environment files

Three `.env` files are required:

- **`.env`** — root config used by docker-compose (database credentials, ports)
- **`backend/.env`** — backend config (keys, database URL, rate limits)
- **`frontend/.env`** — frontend config (API URL)

Run `./scripts/bootstrap-env.sh` to create all three from examples and generate fresh keys.

**Never commit real keys.** The `.env` files are git-ignored.

## Security notes

- secret values are encrypted in the backend before they are written to PostgreSQL
- the database must never store plaintext secret values
- passwords are hashed with Argon2id
- access tokens are short-lived JWTs (capped at 24h even if misconfigured)
- refresh tokens are opaque, rotated on every use, and stored hashed
- service tokens are shown once at creation and stored hashed
- the frontend is not trusted to enforce authorization — backend is authoritative
- audit logs capture sensitive actions without recording secret plaintext

## Cryptographic Architecture

The MVP uses the shared SHARD cryptographic library (`/crypto`) for all encryption:

```
/crypto                          ← Shared authoritative crypto library
├── methods/
│   ├── aesgcm/                 ← AES-256-GCM implementation
│   ├── xchacha20poly1305/      ← XChaCha20-Poly1305
│   ├── keywrap/                ← AES-256-KeyWrap for key encryption
│   └── envelope/               ← Self-describing wire format
├── spec/                       ← Protocol specifications
└── test-vectors/               ← Test vectors for verification

/backend/internal/crypto/       ← MVP's encryption service
└── service.go                  ← Delegates to /crypto/methods/aesgcm
```

**MVP Storage vs. SHARD Envelope Format:**

The MVP stores secrets with separate ciphertext/nonce fields in PostgreSQL. This differs from the SHARD envelope format (used by SDKs for wire transmission):

| Aspect | MVP Storage | SHARD Envelope Format |
|--------|-------------|----------------------|
| Location | PostgreSQL columns | Wire/API transmission |
| Nonce storage | Separate column | Embedded in blob |
| Header | None | Magic + version + algo ID + key version |
| Use case | Backend persistence | SDK communication, key wrapping |

Both use identical AES-256-GCM encryption. The MVP storage model is simpler for the single-master-key approach. The SHARD envelope format supports future KEK/DEK workflows.

**AAD Binding:** Secret ciphertext is bound to `secret:{id}:v{version}` via Additional Authenticated Data (AAD). This prevents ciphertext moving between secrets or versions without detection.

See [CONTINUATION.md](./CONTINUATION.md) for detailed cryptographic design notes.

This MVP is security-minded, but it is still an MVP. Treat it as a controlled local-development system until production hardening work is complete.

## Operational constraints

- do not commit real signing keys, encryption keys, or database credentials
- do not reuse local development keys in any shared environment
- assume TLS termination belongs to deployment infrastructure outside local Docker Compose
- keep business rules in backend services rather than spreading them across handlers

## Directory layout

```
shard-mvp/
|- backend/
|   |- cmd/
|   |   |- api/          # API server entrypoint
|   |   |- seed/        # Development seed command
|   |- internal/         # Business logic packages
|   |   |- auth/         # Passwords, JWT, refresh tokens
|   |   |- crypto/       # AES-256-GCM encryption
|   |   |- rbac/         # Role-based access control
|   |   |- audit/        # Audit logging
|   |   |- secrets/      # Secret CRUD + encryption
|   |   |- middleware/   # Auth, rate limiting, request ID
|   |   |- db/           # pgx, migrations, sqlc queries
|   |   |- config/       # Environment loading
|   |   |- logger/       # Structured JSON logging
|   |   |- http/         # HTTP server and handlers
|   |   |- orgs/         # Organization service
|   |   |- projects/     # Project service
|   |   |- environments/ # Environment service
|   |   |- tokens/       # Service token service
|   |- migrations/       # SQL migrations
|   |- queries/          # sqlc query definitions
|   |- Dockerfile
|   |- .env.example
|- frontend/
|   |- src/
|   |   |- api/          # Typed API client
|   |   |- app/          # Router and bootstrap
|   |   |- pages/        # Route components
|   |   |- components/   # Reusable UI primitives
|   |   |- features/     # Auth, layout, secrets UI
|   |   |- hooks/        # useAsyncData, useAuth, etc.
|   |   |- lib/          # Formatting, RBAC, storage
|   |   |- types/        # TypeScript types
|   |- .env.example
|- infra/docker/
|   |- frontend.Dockerfile
|- scripts/
|   |- bootstrap-env.sh  # Create .env files + generate keys
|   |- generate-keys.sh  # Print keys to stdout
|   |- seed-backend.sh   # Seed database
|   |- migrate.sh        # Manual migration runner
|- docs/
|- docker-compose.yml
|- Makefile
|- README.md
```

## Future roadmap

Near term:

- add machine-auth middleware for service tokens
- improve refresh-token replay handling

Next:

- add membership lifecycle management
- formalize API contracts and shared packages
- improve workspace and secret listing ergonomics

Later:

- integrate external key management
- add enterprise auth and policy controls
- separate deployable services as SHARD moves beyond a single MVP slice

## Reference docs

- [architecture.md](./docs/architecture.md)
- [mvp-scope.md](./docs/mvp-scope.md)
- [continuation-notes.md](./docs/continuation-notes.md)
- [openapi.yaml](./docs/openapi.yaml)
