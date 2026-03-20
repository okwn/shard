# SHARD

<pre>
┌─────────────────────────────────────────────────────────┐
│  🔐  Secrets management for teams that take security    │
│      seriously — without the enterprise complexity.     │
└─────────────────────────────────────────────────────────┘
</pre>

SHARD is a multi-layered team secrets management platform combining encrypted secret storage, protocol-driven cryptographic foundations, and reusable SDKs for modern infrastructure teams.

---

## At a Glance

| Category | Technology |
|----------|------------|
| **Backend** | Go · PostgreSQL · Redis |
| **Frontend** | React · TypeScript |
| **Encryption** | AES-256-GCM · XChaCha20-Poly1305 (future) |
| **Auth** | JWT · Service Tokens · RBAC |
| **Audit** | Immutable event logs |
| **Protocol** | Versioned envelope format |
| **SDKs** | Go · TypeScript |
| **Deployment** | Docker Compose |

---

> *"Built for teams that want better secret hygiene, reusable crypto foundations, and strong access control without heavyweight enterprise complexity."*

---

## The Problem We Solve

Modern infrastructure teams struggle with:

- **Scattered secrets** — `.env` files, wiki pages, Slack messages, code comments
- **No access control** — everyone has the same production database credentials
- **No audit trail** — who accessed what, when, and why?
- **Secrets in version control** — credentials leaked through `git push`
- **No reuse** — encryption logic is reinvented per-project

SHARD provides a structured, auditable path out of this.

---

## What SHARD Includes

SHARD is organized as three complementary layers:

### 1. SHARD Vault (`shard-mvp/`)

A complete, runnable secrets management application:

- Encrypted secret storage with per-version tracking
- Organization / Project / Environment hierarchy
- Role-based access control (Owner · Admin · Developer · Viewer)
- Service tokens for machine authentication
- Immutable audit logs
- React frontend + Go backend API
- PostgreSQL persistence, Redis rate limiting

### 2. SHARD Protocol (`crypto/` + `packages/shard-protocol/`)

A versioned, algorithm-agnostic encryption envelope specification:

```
magic(8) + version(1) + algorithm(2) + key_version(4) + nonce_len(2) + nonce(N) + ciphertext(M)
```

- Explicit algorithm IDs (`0x0001` = AES-GCM, `0x0002` = XChaCha20, `0x0003` = KeyWrap)
- Self-describing binary envelopes for wire transmission
- Registry-based method discovery
- Cryptographic isolation from application logic
- Designed for future: key wrapping, multi-recipient, post-quantum

### 3. SHARD SDKs (`packages/`)

First-party SDKs built on the shared protocol:

- **Go SDK** — Full API client + crypto primitives
- **JS/TS SDK** — TypeScript client + Web Crypto API primitives
- SDKs consume the shared `crypto/` library for cryptographic consistency

---

## Core Capabilities

| Capability | Description |
|------------|-------------|
| **Organizations** | Multi-tenant isolation with role-based membership |
| **Projects** | Logical grouping of environments and secrets |
| **Environments** | dev · staging · production isolation |
| **Encrypted Storage** | AES-256-GCM; ciphertext never stored as plaintext |
| **Secret Reveal** | On-demand decryption with explicit audit event |
| **Versioning** | Immutable secret versions; full history on every rotation |
| **RBAC** | Four roles with explicit permission matrix |
| **Audit Logs** | Append-only events for all sensitive operations |
| **Service Tokens** | Long-lived tokens for CI/CD, prefixed with `shd_st_` |
| **Modular Crypto** | Algorithm registry; methods isolated in `crypto/methods/` |
| **Protocol Envelopes** | Self-describing binary format for wire transmission |
| **Docker Compose** | Full local stack in minutes |

---

## How It Works

```
┌──────────────┐     ┌──────────────┐     ┌──────────────────┐
│   Browser    │────▶│   Go API      │────▶│   PostgreSQL     │
│   (React)    │◀────│  /v1/secrets  │◀────│  (ciphertext)    │
└──────────────┘     └──────┬───────┘     └──────────────────┘
                             │
                    ┌────────┴────────┐
                    │  Redis         │
                    │  (rate limit)  │
                    └────────────────┘
                             │
                    ┌────────┴────────┐
                    │  Crypto Service │
                    │  AES-256-GCM    │
                    │  AAD binding    │
                    └────────────────┘
```

**The flow:**

1. User authenticates via the frontend (JWT + httpOnly cookies)
2. Creates a secret through the API — backend encrypts with AES-256-GCM
3. Encrypted ciphertext and nonce stored in `secret_versions`; plaintext never written to disk
4. Listing secrets returns metadata only — no values exposed
5. Revealing a secret decrypts in-memory, writes an audit event, returns the plaintext
6. All sensitive actions are logged with actor, action, resource, and timestamp

---

## Architecture

```mermaid
graph TB
    subgraph Client
        UI["React Frontend"]
        SDK_GO["Go SDK"]
        SDK_JS["JS/TS SDK"]
    end

    subgraph Backend["shard-mvp"]
        API["Go HTTP API"]
        CRYPTO["Crypto Service\nAES-256-GCM"]
        RBAC["RBAC Service"]
        AUDIT["Audit Service"]
    end

    subgraph Storage
        PG["PostgreSQL\nsecrets · versions\norgs · projects"]
        REDIS["Redis\nrate limiting"]
    end

    subgraph Shared["Shared Libraries"]
        PROTO["shard-protocol\nenvelope · method IDs"]
        CRYPTO_LIB["crypto/\naesgcm · xchacha20 · keywrap"]
        SPECS["crypto/spec/\nenvelope · key-model"]
    end

    UI -->|"Bearer JWT"| API
    SDK_GO -->|"HTTP + JSON"| API
    SDK_JS -->|"HTTP + JSON"| API

    API --> CRYPTO
    API --> RBAC
    API --> AUDIT
    API --> PG
    API --> REDIS

    CRYPTO --> CRYPTO_LIB
    SDK_GO --> PROTO
    SDK_JS --> CRYPTO_LIB
    SDK_GO --> CRYPTO_LIB

    PROTO --> CRYPTO_LIB
```

**Key architectural points:**

- `crypto/` at repository root is the **authoritative** crypto library
- `shard-mvp/backend/internal/crypto/` delegates to `crypto/methods/aesgcm`
- SDKs use the same crypto library for cross-language consistency
- The MVP stores ciphertext and nonce as **separate DB columns** (simpler for single-master-key)
- The SHARD envelope format exists in `crypto/methods/envelope/` for **wire transmission** and future key-wrapped storage

---

## Encryption and Protocol

### MVP: Direct Encryption

The current MVP encrypts secrets directly with a single master key:

```
Secret value
     │
     ▼
  AES-256-GCM Encrypt
  AAD: "secret:{id}:v{version}"
     │
     ▼
ciphertext (+ 16-byte auth tag) + 12-byte nonce
     │
     ▼
  Stored in PostgreSQL as BYTEA columns
```

- The **master key** comes from `SHARD_ENCRYPTION_KEY_B64`
- **AAD** (Additional Authenticated Data) binds ciphertext to `secret:{id}:v{version}`
- Nonce is cryptographically random per encryption
- Tag provides integrity — tampering is detected on decryption

### Future: Protocol-Based Key Wrapping

The `crypto/methods/envelope/` format supports future KEK/DEK workflows:

```
DEK (per-org)         KEK (Vault/AWS KMS)
    │                       │
    ▼                       ▼
  AES-256-GCM ──────────▶  AES-256-KeyWrap
  encrypt secret              wrap DEK
    │                       │
    ▼                       ▼
ciphertext (+ tag)      wrapped DEK
     │
     ▼
SHARD Envelope Format
header + nonce + ciphertext + tag
```

Key rotation becomes: **re-wrap DEKs, don't re-encrypt secrets**.

### Method Registry

| ID | Method | Nonce | Tag | Status |
|----|--------|-------|-----|--------|
| `0x0001` | AES-256-GCM | 12 | 16 | ✅ MVP |
| `0x0002` | XChaCha20-Poly1305 | 24 | 16 | 🔜 Future |
| `0x0003` | AES-256-KeyWrap | 0 | 8 | 🔜 Future |

---

## Secret Lifecycle

```mermaid
sequenceDiagram
    participant User
    participant API
    participant Crypto
    participant DB
    participant Audit

    User->>API: Create secret (value)
    API->>Crypto: Encrypt(value, AAD)
    Crypto-->>API: ciphertext, nonce
    API->>DB: Insert secret + version 1
    API->>Audit: Log secret.created
    User->>API: List secrets
    API->>DB: Query metadata only
    DB-->>User: [secrets without values]
    User->>API: Reveal secret
    API->>DB: Load ciphertext + nonce
    API->>Crypto: Decrypt(ciphertext, nonce, AAD)
    Crypto-->>API: plaintext
    API->>Audit: Log secret.revealed
    API-->>User: { key, value, version }
    User->>API: Rotate (new value)
    API->>Crypto: Encrypt(new_value, AAD)
    Crypto-->>API: ciphertext, nonce
    API->>DB: Insert version 2, update pointer
    API->>Audit: Log secret.updated
```

---

## Repository Structure

```
SHARD/
│
├── crypto/                        Authoritative cryptographic library (Go)
│   ├── crypto.go                  Core interfaces: Method, Encrypter, SealerUnsealer
│   ├── methods/                   Algorithm implementations
│   │   ├── aesgcm/              AES-256-GCM (primary)
│   │   ├── xchacha20poly1305/   XChaCha20-Poly1305
│   │   ├── keywrap/             AES-256-KeyWrap
│   │   └── envelope/            SHARD envelope format
│   ├── spec/                     Protocol specifications
│   └── test-vectors/            Test vectors for all methods
│
├── packages/                     First-party SDKs
│   ├── shard-protocol/           Go protocol definitions
│   ├── shard-sdk-go/             Go SDK (API client + crypto)
│   └── shard-sdk-js/             TypeScript SDK (API client + Web Crypto)
│
├── shard-mvp/                    Full-stack secrets application
│   ├── backend/                  Go HTTP API
│   │   ├── cmd/api/             Server entrypoint
│   │   └── internal/             Services: auth, secrets, crypto, rbac, audit
│   ├── frontend/                 React SPA
│   └── docker-compose.yml        Full local stack
│
├── docs/                         Architecture & API documentation
├── scripts/                       Bootstrap, migration, seed scripts
├── web-docs/                     Browser-based documentation site
│
├── AGENT_GUIDE.md                Agent development guide
├── TASKS.md                      Outstanding tasks
└── KNOWN_GAPS.md                 Known limitations and deferred work
```

---

## Get Started Locally

### Prerequisites

- Docker with Compose plugin (`docker compose`)
- Git

### 1. Clone and enter the repository

```bash
git clone https://github.com/shardhq/shard.git
cd shard
```

### 2. Bootstrap environment files and generate keys

```bash
./scripts/bootstrap-env.sh
```

This creates `.env` files from examples and generates fresh encryption/signing keys.

### 3. Start the full stack

```bash
cd shard-mvp && docker compose up -d
```

This starts PostgreSQL, Redis, the Go backend, and the React frontend.

### 4. Seed development data

```bash
make seed
```

### 5. Open the UI

```
http://localhost:5173
```

**Login credentials (after seeding):**

| Email | Password |
|-------|----------|
| `owner@example.com` | `ChangeThisPassword123!` |

The backend API is available at `http://localhost:8080`.

---

## SHARD MVP Scope

### Included Now

- User registration and login
- Organization bootstrap with role-based membership
- Projects and environments (dev / staging / production)
- Secret creation, listing, reveal, rotation
- Encrypted storage with per-version history
- RBAC: Owner · Admin · Developer · Viewer
- Immutable audit logs for all sensitive actions
- Service tokens (`shd_st_` prefix) for CI/CD
- Docker Compose for full local development

### Planned Post-MVP

- MFA (TOTP)
- SSO / SAML / OIDC integration
- AWS KMS / Vault Transit key wrapping
- Automatic key rotation workers
- Approval workflows / break-glass access
- Full CLI with secret injection
- Rust and Python SDKs
- Post-quantum algorithm support

---

## CLI Reference

The SHARD CLI (`shard`) provides terminal access to all platform features.

### Authentication

```bash
shard auth login --email owner@example.com
shard auth logout
shard auth whoami
```

### Organizations

```bash
shard org list
shard org create --name "Acme Corp"
```

### Projects

```bash
shard project list --org <org-id>
shard project create --org <org-id> --name "api-service"
```

### Environments

```bash
shard env list --project <project-id>
shard env create --project <project-id> --name production
```

### Secrets

```bash
# List secrets (values masked)
shard secrets list --env <env-id>

# Create a new secret
shard secrets set --env <env-id> --key DATABASE_URL --value "postgres://..."

# Reveal a secret value
shard secrets reveal --secret <secret-id>

# Rotate to a new version
shard secrets update --secret <secret-id> --value "postgres://new-connection-string"

# Show secret history
shard secrets versions --secret <secret-id>
```

### Service Tokens

```bash
# Create a service token
shard token create --name "ci-deploy-token" --role developer

# List service tokens
shard token list

# Revoke a token
shard token revoke --token <token-id>
```

### Audit Logs

```bash
# View recent audit events
shard audit list --org <org-id>

# Filter by action type
shard audit list --org <org-id> --action secret.revealed
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](shard-mvp/docs/architecture.md) | System design and data flow |
| [MVP Scope](shard-mvp/docs/mvp-scope.md) | What's in MVP vs. planned |
| [Continuation Notes](shard-mvp/CONTINUATION.md) | Developer context for continuing work |
| [API Specification](shard-mvp/docs/openapi.yaml) | OpenAPI 3.x contract |
| [Crypto Library](crypto/AGENT_GUIDE.md) | Method interfaces and implementation |
| [Agent Guide](AGENT_GUIDE.md) | Coding agent instructions |
| [Web Docs](web-docs/index.html) | Browser-based documentation site |

---

## Roadmap

- [x] MVP: Core secrets CRUD with encrypted storage
- [x] MVP: RBAC with four roles
- [x] MVP: Audit logging
- [x] MVP: Service tokens
- [x] MVP: Docker Compose local development
- [x] Go SDK with API client + crypto primitives
- [x] TypeScript SDK with Web Crypto API
- [ ] MFA (TOTP)
- [ ] SSO / OIDC integration
- [ ] KMS key wrapping (Vault Transit / AWS KMS)
- [ ] Automatic key rotation
- [ ] Approval workflows / break-glass
- [ ] Full CLI with secret injection
- [ ] Python SDK
- [ ] Rust SDK
- [ ] Post-quantum algorithm support

---

## Contributing

Contributions are welcome. Please refer to `AGENT_GUIDE.md` for development conventions and `KNOWN_GAPS.md` for prioritized work items.

When adding cryptographic methods:

1. Implement in `crypto/methods/<name>/`
2. Implement shared interfaces: `Method`, `Encrypter`, `Decrypter`, `SealerUnsealer`
3. Add test vectors in `crypto/test-vectors/<name>/`
4. Register in `crypto/methods/all/all.go`
5. Update SDKs to support the new algorithm

---

## Security

- Secret plaintext never written to database
- Master encryption key managed via environment variable
- Passwords hashed with Argon2id
- JWT access tokens (short-lived); refresh tokens are opaque and rotated on use
- Service token plaintext shown once at creation, stored as hash
- Audit logs are append-only
- RBAC enforced server-side; frontend is untrusted

For full security guidance, see `shard-mvp/docs/threat-model.md`.

---

## License

Proprietary — All rights reserved.
