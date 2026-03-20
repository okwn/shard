# API Spec

## API style

SHARD uses a JSON-over-HTTP API with explicit versioning under `/v1`. The transport contract is designed to be OpenAPI-ready and to keep security-sensitive behavior inside backend services.

The current runnable contract lives in `shard-mvp/docs/openapi.yaml`. This document is the root-level product API guide and should remain stable even if the implementation moves.

## Authentication model

- login and registration return a short-lived access token
- refresh tokens are issued as HttpOnly cookies and rotated on use
- authenticated API calls use `Authorization: Bearer <access_token>`
- service tokens are separate machine credentials and should not be treated as interchangeable with user sessions

## Core resources

- `/v1/auth/*`: registration, login, refresh, logout
- `/v1/me`: current user and memberships
- `/v1/workspace`: org-scoped workspace tree
- `/v1/projects`: project creation
- `/v1/environments`: environment creation
- `/v1/secrets`: secret creation
- `/v1/environments/{environmentId}/secrets`: list secret metadata
- `/v1/secrets/{secretId}/versions`: rotate secret
- `/v1/secrets/{secretId}/reveal`: reveal latest secret value
- `/v1/tokens`: create and list service tokens
- `/v1/tokens/{tokenId}/revoke`: revoke a service token
- `/v1/audit`: list audit events

## Request and response expectations

- requests and responses use JSON
- error responses should use a normalized envelope with machine-readable `code` and human-readable `message`
- secret values should only appear in dedicated reveal responses and one-time token creation responses
- list endpoints should return explicit collections rather than overloaded object shapes

Example error envelope:

```json
{
  "error": {
    "code": "forbidden",
    "message": "insufficient permissions"
  }
}
```

## Security rules by endpoint class

Auth endpoints:

- unauthenticated by design
- rate-limited
- must never log plaintext passwords

Workspace and metadata endpoints:

- require valid user access token
- must enforce org membership checks

Secret write and reveal endpoints:

- require valid user access token
- must enforce RBAC before any crypto or data fetch that would expose plaintext
- must write audit events

Token management endpoints:

- require admin-level or owner-level privileges
- must never return token hashes
- plaintext token material may be returned only once at creation time

Audit endpoints:

- require admin-level or owner-level privileges
- must not include secret values in metadata

## Compatibility stance

The MVP API should be treated as a working control-plane contract, not a frozen public platform contract. Breaking changes are acceptable during early development if they improve security or correctness, but they should still be documented here and in the OpenAPI file.
