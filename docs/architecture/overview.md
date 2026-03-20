# SHARD Architecture Overview

## Product intent

SHARD is a team-oriented secrets management platform. The current MVP is intentionally scoped around secure secret storage and controlled retrieval for small teams, not personal password storage and not unstructured note taking.

## Monorepo strategy

The root repository is split into stable domains:

- `apps/` is reserved for future deployable surfaces outside the MVP.
- `packages/` is reserved for shared contracts, SDKs, and reusable components.
- `infra/` is reserved for reusable deployment infrastructure.
- `docs/` holds architectural guidance that should remain valid even as code moves.
- `shard-mvp/` is the first executable slice of the product.

This structure keeps the MVP isolated enough to ship while leaving room for later extraction into shared packages and additional services.

## MVP system shape

The `shard-mvp` system is a four-service local stack:

1. React frontend for operator workflows.
2. Go backend API for auth, RBAC, secret lifecycle, and audit trails.
3. PostgreSQL for durable data.
4. Redis for rate limiting and token/session support primitives.

## Backend boundaries

The backend is split along operational concerns:

- `backend/internal/config`: explicit environment loading and validation.
- `backend/internal/crypto`: AES-256-GCM encryption and decryption.
- `backend/internal/auth`: password hashing and token primitives.
- `backend/internal/authz`: centralized role/action policy checks.
- `backend/internal/store`: SQL persistence and transaction helpers.
- `backend/internal/services`: application workflows and business rules.
- `backend/internal/api`: HTTP handlers, middleware, and transport DTOs.

This keeps security-critical logic testable and easy to audit.

## Data model

The initial schema supports:

- users
- organizations
- memberships
- projects
- environments
- secrets
- secret versions
- refresh tokens
- service tokens
- audit logs

Secrets are scoped to a project and environment. New secret material creates a new immutable `secret_versions` row while the `secrets` row tracks metadata and the latest version pointer.

## Intended extension points

- External secret injection agents and SDKs.
- Enterprise auth providers and SCIM-style provisioning.
- Per-project membership and approval workflows.
- Envelope encryption with KMS-backed data keys.
- Policy packs and break-glass access flows.
