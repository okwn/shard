# ADR 0003: Token Strategy

## Status

Accepted

## Context

SHARD needs three distinct token types with different trust models and lifetimes. User sessions must be short-lived and revocable. Service tokens need to work in automated pipelines without browser-based refresh flows. The system must support revocation across all token types.

## Decision

Use a three-token model:

1. **Access tokens**: short-lived JWTs (15 minutes), stateless, carry user ID and role claims
2. **Refresh tokens**: opaque, stored hashed, rotated on every use, HttpOnly cookie
3. **Service tokens**: opaque, shown once at creation, stored hashed with visible prefix for identification

Access tokens are verified with a shared HMAC-SHA256 signing key. Refresh tokens are stored as SHA-256 hashes in PostgreSQL with a link to the user and a `used_at` timestamp that is updated transactionally during rotation.

Service tokens inherit the creator's role at issuance time and cannot be upgraded. They do not expire in the MVP but can be revoked.

## Consequences

Positive:

- short access token lifetime limits exposure from token theft
- refresh token rotation reduces replay window
- service tokens are usable in CI/CD and script contexts without session cookies
- revocation is possible for all token types

Negative:

- refresh token rotation requires careful transaction handling to avoid race conditions
- service token storage without expiry requires careful revocation UX
- JWT access tokens cannot be individually revoked before expiry

## Implementation notes

- refresh token rotation must be transactional: mark old token used, insert new token, update `used_at`
- access token claims should be minimal: `sub` (user ID), `role`, `org_id`, `exp`
- service token prefix should be the first 8 characters of the hash for human identification
- rotate refresh tokens on every `/v1/auth/refresh` call, not on a schedule
