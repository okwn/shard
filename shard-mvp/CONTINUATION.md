# Developer Continuation Notes

This document is for any engineer or coding agent continuing SHARD development. It captures context that is not obvious from reading the code alone.

---

## Critical Safety Rules

### Never Do These Things

1. **Never log secret values, tokens, keys, or passwords.** The `internal/logger` uses structured JSON. Before logging anything, ask: could this contain a secret? If yes, don't log it.
2. **Never commit real credentials.** This includes `.env` files, `go.sum` with real keys (impossible, but don't try), database URLs with real credentials, or any file containing `shard_dev_password` or similar.
3. **Never bypass RBAC checks.** The `internal/rbac.Check()` function is the single source of truth for authorization. Do not add handler-level bypasses.
4. **Never store plaintext secret values.** All secrets are encrypted via `internal/crypto`. If you're adding a new secret storage path, it must go through encryption first.
5. **Never disable `golangci-lint` rules** without explicit justification and a comment explaining why.

---

## Key Architectural Decisions

### Encryption Is Application-Layer

Secrets are encrypted in Go before being written to PostgreSQL. The database only ever stores ciphertext. This means:
- A compromised database does not expose secret values.
- The `internal/crypto` package must be used for all secret read/write operations.
- The encryption key (`SHARD_ENCRYPTION_KEY_B64`) must be available at runtime.

### SHARD Cryptographic System

The SHARD project defines a layered cryptographic architecture:

```
┌─────────────────────────────────────────────────────────────┐
│                     SHARD Crypto Library                      │
│                    github.com/shardhq/shard-mvp/crypto       │
├─────────────────────────────────────────────────────────────┤
│  methods/           │  core interfaces  │  spec/           │
│  ├── aesgcm/        │  crypto.go        │  spec.md          │
│  ├── xchacha20poly/ │  (Encrypter,      │  envelope-v1.md   │
│  ├── keywrap/       │   Decrypter,      │  key-model.md     │
│  └── envelope/      │   SealerUnsealer) │  method-ids.md    │
└─────────────────────────────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
     ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
     │ shard-mvp   │  │ shard-sdk-go│  │ shard-sdk-js│
     │ backend     │  │ (Go)        │  │ (TypeScript)│
     └─────────────┘  └─────────────┘  └─────────────┘
```

**Two Encryption Contexts:**

1. **SHARD Envelope Format** (`crypto/methods/envelope/`): A self-describing binary format with magic bytes, algorithm ID, key version, and nonce embedded. Used for wire transmission and SDK-client workflows.

   Format: `header(17) + nonce(N) + ciphertext + tag`
   - Magic: `0x5348415244454E56` ("SHARDENV", 8 bytes)
   - Version: 1 (1 byte)
   - Algorithm ID: 0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
   - Key Version: caller-supplied (4 bytes)
   - Nonce Length: method-dependent (2 bytes)
   - Nonce: method-dependent (typically 12 or 24 bytes)
   - Ciphertext: encrypted data + 16-byte auth tag

2. **MVP Storage Format** (`shard-mvp/backend/internal/crypto/`): For database storage, the MVP stores ciphertext and nonce as separate fields. This is simpler for the single-master-key model.

   DB columns: `ciphertext BYTEA, nonce BYTEA, key_version INTEGER`

   Both formats use identical AES-256-GCM under the hood — only the framing differs.

**Algorithm Support:**

| Method | ID | Nonce | Tag | Availability |
|--------|----|-------|-----|--------------|
| AES-256-GCM | 0x0001 | 12 | 16 | Go stdlib + noble/ciphers |
| XChaCha20-Poly1305 | 0x0002 | 24 | 16 | noble/ciphers |
| AES-256-KeyWrap | 0x0003 | 0 | 8 | Go stdlib |

### Key Model: MVP vs. Future

**Current MVP (direct encryption):** The master key is used directly as the DEK. All secrets share one key. Key rotation requires re-encrypting every secret. This is deliberate simplicity.

**Future (KEK/DEK with key wrapping):** A KEK stored in Vault Transit or AWS KMS wraps per-org DEKs. Key rotation re-wraps DEKs without re-encrypting secrets. See `crypto/spec/envelope-encryption.md` for the full design.

The vault's `internal/crypto.Service` delegates to `crypto/methods/aesgcm`. The envelope format (`crypto/methods/envelope/`) is available for future key-wrapped storage without changing the vault's API surface.

### AAD (Additional Authenticated Data)

The SHARD system uses AAD to cryptographically bind ciphertext to its context:

```go
// Secret AAD format
aad := fmt.Sprintf("secret:%s:v%d", secretID, version)
// Example: "secret:sec_abc123:v1"
```

AAD is authenticated but NOT encrypted. If AAD doesn't match during decryption, authentication fails. This prevents:
- Moving ciphertext between secrets
- Moving ciphertext between versions
- Silent data corruption

### Token Rotation Is Transactional

Refresh token rotation happens inside a PostgreSQL transaction. The old token is revoked and the new token is created atomically. If the transaction fails, neither change persists. This prevents token reuse attacks where an attacker tries to use an already-rotated token.

### Audit Logs Are Append-Only

Audit logs are write-only from the application's perspective. There is no `UPDATE` or `DELETE` on the `audit_logs` table. If you need to filter audit logs, do so at read time with `WHERE` clauses.

### RBAC Is Centralized

Authorization checks use `internal/rbac.Check(role, action)`. For service tokens, use `internal/rbac.CheckActor(ctx, queries, rbac.Actor{UserID: actor.UserID, TokenRole: actor.TokenRole}, organizationID, action)` which automatically resolves the effective role from membership (user tokens) or token role (service tokens).

Do not scatter permission checks through handlers. If a new action is needed, add it to `internal/rbac/rbac.go` and update the permission matrix.

### Frontend Is Untrusted

The frontend performs optimistic UI updates and role-based rendering, but all authorization decisions are enforced in the backend. Never add a security control that relies on frontend state.

---

## Service Token Authentication (Implemented)

Service tokens (`shd_st_` prefix) are now supported for API authentication. The following changes were made:

### Middleware (`internal/middleware/auth.go`)

`Authenticate` now takes a `*sqlc.Queries` as a second argument and detects `shd_st_` prefixed tokens:
- Extracts prefix from token (first 18 characters)
- Calls `tokens.ValidateServiceToken(ctx, raw, queries)`
- On success: creates `Principal` with `IsServiceToken=true`, `TokenID`, `TokenRole`

### Principal (`internal/middleware/request.go`)

```go
type Principal struct {
    UserID        string
    Email         string
    RequestID     string
    IPAddress     string
    UserAgent     string
    IsServiceToken bool
    TokenID       string
    TokenRole     string
}
```

### Token Validation (`internal/auth/tokens.go`)

Added `ValidateServiceToken` which:
- Parses the service token prefix and hash
- Looks up tokens by prefix via `queries.GetAPITokensByPrefix`
- Uses constant-time comparison against stored hashes
- Checks expiry (`ErrServiceTokenExpired`)

Added `ServiceClaims` struct and `ErrServiceTokenExpired`/`ErrServiceTokenRevoked` errors.

### Audit Actor (`internal/audit/service.go`)

```go
type Actor struct {
    UserID    string
    Email     string
    RequestID string
    IPAddress string
    UserAgent string
    TokenID   string
    TokenRole string
}
```

### Pending Service Token Items

1. ~~**Extend `rbac.Check`** to accept a token role directly when `actor.UserID == ""`~~ — DONE (Session 16)
2. ~~**Update service methods** (`secrets/service.go`, etc.) to skip `GetOrganizationMember` when `actor.UserID == ""` but `actor.TokenRole != ""`~~ — DONE (Session 16)
3. ~~**Update `ListAudit`** to accept service token roles for audit log access~~ — DONE (Session 16)
4. **Add `UpdateAPITokenLastUsed`** call when a service token successfully authenticates — PENDING

### Service Token RBAC Implementation (Session 16)

Added to `internal/rbac/rbac.go`:

```go
type Actor struct {
    UserID    string
    TokenRole string
}

func EffectiveRole(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string) (string, error)
func CheckActor(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string, action string) error
```

`EffectiveRole` returns the role from membership (user tokens) or `actor.TokenRole` (service tokens).
`CheckActor` combines `EffectiveRole` + `Check` in one call.

All services updated to use `EffectiveRole`/`CheckActor`:
- `secrets/service.go`: Create, List, Reveal, Rotate, Delete, ListVersions, loadScope
- `projects/service.go`: Create, List, Update
- `environments/service.go`: Create, List
- `tokens/service.go`: Create, List, Revoke
- `orgs/service.go`: InviteMember, ListMembers, AssignRole
- `audit/service.go`: ListForActor

---

## Envelope Format Bug Fix (Completed)

**Bug:** `Encrypt` stored `nonce || ciphertext || tag` in `Envelope.Ciphertext` (from `AEAD.Seal`). `Decrypt` then passed `nonce` (from header) AND `ciphertext` (which contained nonce prefix) to `DecryptToKey`, double-counting the nonce and causing authentication failures.

**Fix:** `Encrypt` now strips the nonce prefix before storing: `Ciphertext = encrypted || tag` (no nonce). `Decrypt` passes `ciphertext` (no nonce prefix) and `nonce` (from header) separately to `DecryptToKey`, which is the correct `gcm.Open(nil, nonce, ciphertext, aad)` format.

**Same bug existed in `EncryptStreaming`** (for AEAD methods): `SealerUnsealer.Seal` returns `nonce || encrypted || tag`, stored as `Ciphertext`. `DecryptStreamingBytes` was passing `nonce || encrypted || tag` directly to `Unseal` without prepending the nonce separately. Fixed by:
1. `EncryptStreaming` now extracts `nonce` and stores `ciphertextWithoutNonce = encrypted || tag` separately
2. Added `DecryptStreamingBytes` that reads `nonce` from header and `ciphertext` from body, reconstructs `nonce || ciphertext` before calling `sealer.Unseal`

**Key consequence:** Envelopes are now stored as `header(17) + nonce(N) + encrypted + tag`. The nonce is written exactly once. This is verifiable:
```
# AES-GCM: 17 + 12 + plaintext_len + 16
# XChaCha20: 17 + 24 + plaintext_len + 16
# KeyWrap: 17 + 0 + key_len + 8
```

---

## Important Package Boundaries

### `internal/auth` — Authentication Only

Handles user registration, login, logout, and token lifecycle. Does **not** handle authorization. Do not add permission checks here.

### `internal/crypto` — Encryption Only

Handles AES-256-GCM encryption and decryption by delegating to `crypto/methods/aesgcm`. Does **not** handle key derivation or key rotation (future work). The envelope format (`crypto/methods/envelope/`) is available for future key-wrapped storage.

### `internal/rbac` — Authorization Only

Defines roles and permission checks. Does **not** interact with the database.

### `internal/audit` — Audit Logging Only

Writes audit records. Does **not** enforce permissions. All write calls must include the full `audit.Entry` with `ActorUserID`, `Action`, `ResourceType`, and `ResourceID`.

### `internal/secrets` — Secrets Lifecycle

Orchestrates secret creation, rotation, reveal, and deletion. Calls `internal/crypto` for encryption. Calls `internal/audit` for logging. Calls `internal/rbac` for authorization.

### `internal/http/server.go` — Thin HTTP Layer

HTTP handlers delegate to service packages. The handler layer does not contain business logic. If you're adding a new endpoint, add the handler in `server.go` and the business logic in the appropriate service package.

---

## Environment Variables That Require Care

| Variable | Risk | Notes |
|----------|-------|-------|
| `SHARD_ENCRYPTION_KEY_B64` | **Critical** | Master encryption key. Lost = secrets unrecoverable. |
| `SHARD_JWT_SIGNING_KEY_B64` | **High** | Signs access tokens. Compromised = token forgery. |
| `SHARD_PASSWORD_PEPPER` | **High** | Server-side password enhancement. Must be stable across restarts. |
| `SHARD_DATABASE_URL` | **High** | Database credentials. Must not be logged. |
| `SHARD_COOKIE_SECURE` | **Medium** | Must be `true` in production with HTTPS. |

---

## Adding a New Feature

### 1. Define the API Contract First

Before writing code, define the HTTP endpoint shape in `docs/api-spec.md` or `cli/docs/command-contracts.md`. This forces you to think about:
- What resource is being acted on?
- What authorization is required?
- What audit events should be recorded?
- What error cases exist?

### 2. Add the Database Layer

1. Add SQL migrations to `backend/migrations/`.
2. Add sqlc query definitions to `backend/queries/`.
3. Regenerate models (if using sqlc).

### 3. Add the Service Layer

1. Create or extend a service in `internal/<domain>/service.go`.
2. Add RBAC checks using `internal/rbac.Check()`.
3. Add audit logging using `internal/audit.Service.Write()`.
4. Return typed errors using `httpapi.NewError()`.

### 4. Add the HTTP Handler

1. Add the route in `internal/http/server.go`.
2. Extract actor information from context using `middleware.PrincipalFromContext()`.
3. Delegate to the service layer.
4. Use `httpapi.WriteJSON()` for responses.

### 5. Add Tests

- Unit tests for business logic in `internal/<domain>/`.
- Integration tests in `internal/integration/` if the feature involves multiple packages.
- RBAC and encryption logic must have tests.

---

## Testing Guidelines

### What Must Be Tested

| Package | Test Type | Coverage Target |
|---------|-----------|----------------|
| `internal/crypto` | Unit | 100% — encryption is security-critical |
| `internal/auth` | Unit + Integration | Token lifecycle, password operations |
| `internal/rbac` | Unit | All role × action combinations |
| `internal/secrets` | Unit + Integration | Encryption + reveal authorization |
| `internal/audit` | Unit | Log creation, metadata validation |

### What to Mock

- `internal/db` — mock the `*sqlc.Queries` type for unit tests if needed
- Redis — integration tests use real Redis; unit tests should not need Redis
- HTTP client — mock at the API client boundary

### Running Tests

```bash
# Unit tests only (no external dependencies)
cd backend && go test -v ./internal/...

# With integration tests (requires postgres + redis via docker compose)
cd .. && ./scripts/run-integration-tests.sh
```

---

## Common Pitfalls

### Forgetting to Hash Refresh Tokens

Refresh tokens are stored as SHA-256 hashes, not plaintext. Use `auth.HashOpaqueToken()`. If you store a raw refresh token, it will be a security incident.

### Forgetting Audit Logs on Sensitive Actions

Every operation that creates, reveals, rotates, or deletes a secret must be audit-logged. The same applies to token creation, revocation, and role changes. If you're not sure whether to log something, log it.

### Leaking Error Details to Clients

Error messages must not include internal details (stack traces, SQL errors, key values). Use `httpapi.NewError()` with a public message and an internal log with the full error.

### Storing Secret Plaintext in Audit Metadata

Never do this:
```go
audit.Write(ctx, q, actor, audit.Entry{
    Metadata: map[string]any{
        "secret_value": secretValue, // WRONG
    },
})
```

Do this instead:
```go
audit.Write(ctx, q, actor, audit.Entry{
    Metadata: map[string]any{
        "secret_key":    secret.Key,
        "version":       secret.latest_version,
    },
})
```

---

## Documentation Expectations

- **API changes** must update `docs/api-spec.md` or the relevant ADR.
- **New security-relevant behavior** must update `docs/threat-model.md`.
- **New RBAC actions** must update `docs/rbac-matrix.md`.
- **Migration changes** must be documented in the migration SQL comment.

---

## Code Review Checklist

Before merging any PR, verify:

- [ ] No secrets, keys, or credentials in any file
- [ ] `golangci-lint` passes on backend code
- [ ] ESLint passes on frontend code
- [ ] All new code has tests
- [ ] RBAC permission matrix is updated if new actions were added
- [ ] Audit logging is present for all sensitive operations
- [ ] Error messages are user-friendly, not internal details
- [ ] No synchronous logging of sensitive values
