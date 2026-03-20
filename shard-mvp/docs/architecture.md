# SHARD MVP Architecture

## Runtime topology

- `frontend`: React SPA for human operators.
- `backend`: Go HTTP API with JSON responses, bearer access tokens, and httpOnly refresh cookies.
- `db`: PostgreSQL 16 for persistent state.
- `redis`: Redis 7 for rate limiting primitives.

## Backend layering

- `backend/cmd/api`: process bootstrap, dependency wiring, graceful shutdown.
- `backend/cmd/seed`: idempotent local seed path for a first org, project, environment, and secret.
- `backend/internal/http`: thin HTTP transport, route registration, cookie handling, JSON error shape.
- `backend/internal/middleware`: request IDs, recovery, request logging, auth, and Redis-backed rate limiting.
- `backend/internal/auth`: Argon2id hashing, JWT access tokens, hashed rotating refresh tokens, auth workflows.
- `backend/internal/orgs`, `projects`, `environments`, `secrets`, `tokens`: service-layer business logic.
- `backend/internal/rbac`: centralized permission model supporting both user actors (via organization membership) and service token actors (via scoped permissions).
- `backend/internal/audit`: audit log writing and scoped listing.
- `backend/internal/crypto`: AES-256-GCM encryption and decryption for secret payloads. Delegates to the shared SHARD crypto library (`/crypto/methods/aesgcm`) rather than using ad-hoc crypto logic.
- `backend/internal/db/sqlc`: query layer shaped for sqlc, backed by pgx.
- `backend/migrations` and `backend/queries`: schema and query source of truth.

## Data flow

1. HTTP handlers decode and validate request shape, then delegate to a service.
2. Services load scope, enforce RBAC centrally, and run transactional workflows through `internal/db`.
3. Secret writes encrypt plaintext with AES-256-GCM (via `/crypto/methods/aesgcm`) before inserting immutable `secret_versions` rows. Each version uses distinct AAD binding: `secret:{id}:v{version}`.
4. Secret reveals load the latest version, decrypt in-process, and emit an explicit audit event.
5. Refresh token rotation reads the stored token row in a transaction, revokes it, and inserts the successor token hash.

## Security model

### Actor Model

The system supports two types of actors:

1. **User Actors** (`ActorTypeUser`): Human users whose permissions derive from organization membership roles.
2. **Service Token Actors** (`ActorTypeServiceToken`): Machine credentials with scoped permissions that cannot perform member management operations.

### RBAC Roles

| Role | Description |
|------|-------------|
| `owner` | Full access including org creation and member role assignment |
| `admin` | Full access except cannot create orgs or assign owner |
| `developer` | Can manage secrets, environments, and project contents |
| `viewer` | Read-only access to secrets, projects, and environments |

### Service Token Scoping

Service tokens have explicit scopes that restrict their access:

- **Org-wide scope**: Token can access all projects in the organization
- **Project scope**: Token can only access a specific project

Service tokens **cannot** perform member management operations (`member.invite`, `member.list`, `member.role.assign`). These are user-only operations requiring human judgment.

### Permission Matrix

| Action | Owner | Admin | Developer | Viewer | Service Token |
|--------|-------|-------|-----------|--------|---------------|
| org.create | ✓ | ✗ | ✗ | ✗ | N/A |
| org.read | ✓ | ✓ | ✓ | ✓ | N/A |
| member.invite | ✓ | ✓ | ✗ | ✗ | **User-only** |
| member.list | ✓ | ✓ | ✓ | ✓ | **User-only** |
| member.role.assign | ✓ | ✓ | ✗ | ✗ | **User-only** |
| project.create | ✓ | ✓ | ✗ | ✗ | N/A |
| project.list | ✓ | ✓ | ✓ | ✓ | ✓* |
| project.update | ✓ | ✓ | ✓ | ✗ | ✓* |
| environment.create | ✓ | ✓ | ✓ | ✗ | ✓* |
| environment.list | ✓ | ✓ | ✓ | ✓ | ✓* |
| secret.create | ✓ | ✓ | ✓ | ✗ | ✓* |
| secret.list | ✓ | ✓ | ✓ | ✓ | ✓* |
| secret.reveal | ✓ | ✓ | ✓ | ✗ | ✓* |
| secret.update | ✓ | ✓ | ✓ | ✗ | ✓* |
| secret.delete | ✓ | ✓ | ✗ | ✗ | ✓* |
| audit.list | ✓ | ✓ | ✗ | ✗ | N/A |
| token.create | ✓ | ✓ | ✗ | ✗ | N/A |
| token.list | ✓ | ✓ | ✓ | ✓ | N/A |
| token.revoke | ✓ | ✓ | ✗ | ✗ | N/A |

*Service tokens require appropriate scope (org-wide or project-specific) matching the resource.

### Role Assignment Hierarchy

- Owners can assign any role (owner, admin, developer, viewer)
- Admins can assign admin, developer, viewer but not owner
- Developers and viewers cannot assign roles

### Secret Encryption

- Secret values are encrypted with AES-256-GCM (via shared `/crypto` library) before insert into `secret_versions`.
- The MVP uses a single master key for all secrets. Key rotation requires re-encrypting all secrets. Future versions will support KEK/DEK with key wrapping via Vault Transit or AWS KMS.
- AAD (Additional Authenticated Data) in format `secret:{id}:v{version}` cryptographically binds each ciphertext to its secret identity.
- The MVP stores ciphertext and nonce as separate database columns. This differs from the canonical SHARD envelope format which embeds all fields in a self-describing binary blob. Conversion functions in `internal/crypto/envelope_bridge.go` enable lossless conversion between formats. See [storage-format.md](storage-format.md) for details.
- `key_version` in `secret_versions` records which encryption key was used. The `DecryptSecretWithKeyVersion` function validates this version against the current supported key. MVP supports only key version 1; future versions will use this field for key rotation.
- Passwords are hashed with Argon2id and an optional pepper.
- Access tokens are JWTs signed with an environment-provided symmetric key.
- Refresh tokens are opaque random values; only their SHA-256 hash is stored.
- Sensitive actions generate audit events with request metadata.
- Secret metadata and secret values are separated across `secrets` and `secret_versions`.
- Rate limiting is applied to login, refresh, secret reveal, secret create/rotate, and token creation paths through Redis.

## Primary workflows

1. Registration creates a user record, hashes the password, starts a session, and audits the registration.
2. Login checks Argon2id password hashes, rate limits attempts through Redis, and issues access plus refresh tokens.
3. Organization owners or admins invite existing registered users and assign roles through the org service.
4. Secret creation or rotation performs an RBAC check, encrypts the value, inserts a new immutable secret version, updates the latest version pointer, and writes an audit log.
5. Secret reveal performs an RBAC check, decrypts the latest version, and writes an explicit reveal audit log.
6. Service token creation stores only a token hash and returns the plaintext token once.

## Continuation guidance

- Keep handlers transport-focused; avoid direct SQL or crypto operations in HTTP code.
- Add new permissions in `backend/internal/rbac/rbac.go` first, then wire service logic.
- Prefer additive migrations and immutable audit/secret version records.
- Keep legacy scaffold files behind the `legacy` build tag unless they are intentionally reintroduced.
