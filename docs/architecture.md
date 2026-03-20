# Architecture

## Platform overview

SHARD is organized as a three-layer platform:

```
┌─────────────────────────────────────────────────────────────┐
│                    SHARD Platform                           │
│                                                             │
│  ┌─────────────────────┐    ┌──────────────────────────┐  │
│  │  SHARD Protocol     │    │     SHARD Vault          │  │
│  │                     │    │                          │  │
│  │  V1 encryption      │    │  Secrets management      │  │
│  │  envelope format    │    │  + RBAC + audit          │  │
│  │                     │    │                          │  │
│  │  Standalone        │    │  Built on SHARD Protocol │  │
│  │  (no vault needed) │    │                          │  │
│  └─────────────────────┘    └──────────────────────────┘  │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐  │
│  │              SHARD SDKs (Go, TypeScript/JS)         │  │
│  └─────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

**SHARD Protocol** — a versioned, algorithm-agnostic encryption envelope format. It defines how encrypted payloads are structured so any conforming implementation (in any language) can produce and consume them. Used standalone in any application without SHARD Vault.

**SHARD Vault** — the secrets management product. Uses SHARD Protocol as its encryption substrate. Manages orgs, projects, environments, secrets, RBAC, and audit.

**SHARD SDKs** — language-specific libraries (Go, TypeScript/JS) that expose both the protocol layer and the vault API client.

## Repository shape

The root repository is split into durable domains:

```
SHARD/
├── docs/                    # Product, architecture, threat model, RBAC, ADRs
├── infra/                   # Shared deployment and infrastructure assets
├── scripts/                 # Root-level automation hooks
├── apps/                    # Future deployable surfaces outside MVP
├── packages/                 # Protocol specs and SDKs
│   ├── shard-protocol/      # V1 encryption envelope spec + Go impl
│   ├── shard-sdk-go/         # Go SDK (protocol + vault client)
│   └── shard-sdk-js/         # TypeScript/JS SDK
└── shard-mvp/               # SHARD Vault — runnable MVP
```

## Why a separate protocol layer?

Separating the encryption protocol from the vault product means:

- Teams can adopt the protocol without committing to SHARD Vault
- Encryption format is stable and independently testable
- Multiple language SDKs can be built against a clear spec without sharing code
- The vault product can evolve its API and features without changing how secrets are encrypted

## Backend responsibilities

The backend owns security-sensitive behavior and keeps that logic out of handlers:

- authentication
  - Argon2id password hashing
  - JWT access token issuance
  - opaque refresh token rotation
- authorization
  - centralized RBAC checks
  - org and project/environment scoping decisions
- secret lifecycle
  - create secret metadata
  - encrypt secret material
  - append immutable secret versions
  - reveal latest value only through controlled application paths
- auditability
  - write audit events for login, token operations, secret create/rotate/reveal, and admin actions

Handlers should remain thin. Transport code parses requests, resolves actor context, and delegates to services. Services own business rules. Store code owns SQL.

## Frontend responsibilities

The frontend is an operator surface, not a source of trust. It should:

- manage authenticated sessions using short-lived access tokens in memory
- call the backend with `credentials: include` for refresh-token cookies
- present organization, project, environment, secret, token, and audit data
- avoid storing secrets or access tokens in browser storage when not required

The frontend should never become the place where authorization or encryption policy is enforced.

## Database responsibilities

PostgreSQL stores:

- identities and memberships
- project/environment hierarchy
- secret metadata
- encrypted secret version records
- refresh token hashes
- service token hashes
- audit logs

Important rule: secret values never persist as plaintext in PostgreSQL. Only ciphertext, nonce, version metadata, and references are stored.

## Redis responsibilities

Redis is included for narrow, practical purposes:

- rate limiting login and refresh flows
- future support for short-lived session state or background job coordination

Redis is not the source of truth for identities, roles, or secret material.

## Encryption flow

SHARD uses application-layer encryption for secret values:

1. The backend receives a secret write request.
2. RBAC is checked before any secret operation proceeds.
3. The backend derives authenticated additional data from secret scope and version context.
4. The backend encrypts the plaintext with AES-256-GCM using the configured master key.
5. PostgreSQL stores ciphertext, nonce, key version, and immutable version metadata.
6. On reveal, the backend loads the latest version, decrypts it in memory, returns the value to the authorized caller, and writes an audit event.

This design means a database snapshot alone should not reveal plaintext secret values.

## Main trust boundaries

- browser to backend
- backend to PostgreSQL
- backend to Redis
- deployment runtime to secret and signing key material

Production hardening should focus on tightening these boundaries rather than adding cosmetic complexity.

## Path from MVP to production

The intended path is incremental:

1. validate the core secret lifecycle in `shard-mvp`
2. extract shared contracts and libraries into `packages/`
3. separate deployment concerns into reusable assets under `infra/`
4. add machine-auth and enterprise identity integrations
5. add KMS-backed key management and stronger operational controls

The monorepo exists so this transition can be additive, not a rewrite.
