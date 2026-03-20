# SHARD CLI — Command Contracts

This document defines the API contracts that back each CLI command. All contracts assume:

- Base URL: `http://localhost:8080/v1` (configurable via `--api-url` or `SHARD_API_URL`)
- Authentication: `Authorization: Bearer <token>` header
- Content-Type: `application/json`
- Error format: `{ "error": { "code": "...", "message": "..." } }`

---

## Auth Commands

### `POST /v1/auth/login`

**CLI**: `shard auth login [--email EMAIL] [--password PASSWORD]`

Request:
```json
{
  "email": "owner@example.com",
  "password": "ChangeThisPassword123!"
}
```

Response `200 OK`:
```json
{
  "access_token": "eyJhbG...",
  "refresh_token": "shd_rt_...",
  "access_token_expires_at": "2026-03-20T15:30:00Z",
  "user": {
    "id": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
    "email": "owner@example.com",
    "full_name": "Seed Owner"
  },
  "memberships": [
    {
      "id": "...",
      "organization_id": "b1ffcd88-...",
      "role": "owner",
      "organization_name": "Seed Organization",
      "organization_slug": "seed-organization"
    }
  ]
}
```

Error responses: `401` for invalid credentials, `429` for rate limited.

---

### `POST /v1/auth/refresh`

**CLI**: Automatic (session refresh)

Request (no body; uses HttpOnly cookie or stored refresh token):
```
POST /v1/auth/refresh
```

Response: Same as login response with new tokens.

---

### `POST /v1/auth/logout`

**CLI**: `shard auth logout`

Request:
```
POST /v1/auth/logout
Authorization: Bearer <access_token>
```

Response: `204 No Content`

---

### `GET /v1/me`

**CLI**: `shard auth status`

Request:
```
GET /v1/me
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "user": { "id": "...", "email": "...", "full_name": "..." },
  "memberships": [...]
}
```

---

## Organization Commands

### `GET /v1/orgs`

**CLI**: `shard org list`

Request:
```
GET /v1/orgs
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "items": [
    { "id": "...", "slug": "seed-organization", "name": "Seed Organization" }
  ]
}
```

---

## Project Commands

### `GET /v1/orgs/{org_id}/projects`

**CLI**: `shard project list [--org SLUG]`

Request:
```
GET /v1/orgs/{org_id}/projects
Authorization: Bearer <access_token>
```

Query params: `?include_archived=false` (default)

Response `200 OK`:
```json
{
  "items": [
    {
      "id": "...",
      "organization_id": "...",
      "slug": "platform",
      "name": "platform",
      "description": "...",
      "created_at": "...",
      "archived_at": null
    }
  ]
}
```

---

### `POST /v1/orgs/{org_id}/projects`

**CLI**: `shard project create <name> --org SLUG [--description DESC]`

Request:
```json
{ "name": "payments", "slug": "payments", "description": "Payment service" }
```

Response `201 Created`: Created project object.

---

## Environment Commands

### `GET /v1/projects/{project_id}/environments`

**CLI**: `shard env list --project <name>`

Request:
```
GET /v1/projects/{project_id}/environments
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "items": [
    {
      "id": "...",
      "project_id": "...",
      "slug": "production",
      "name": "Production",
      "created_at": "..."
    }
  ]
}
```

---

### `POST /v1/projects/{project_id}/environments`

**CLI**: `shard env create <name> --project <name>`

Request:
```json
{ "name": "staging", "slug": "staging" }
```

Response `201 Created`: Created environment object.

---

## Secrets Commands

### `GET /v1/environments/{env_id}/secrets`

**CLI**: `shard secrets list --project <p> --env <e>`

Request:
```
GET /v1/environments/{env_id}/secrets
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "items": [
    {
      "id": "sec_abc123",
      "project_id": "...",
      "environment_id": "...",
      "key": "DATABASE_URL",
      "description": "PostgreSQL connection string",
      "latest_version": 3,
      "created_at": "...",
      "archived_at": null
    }
  ]
}
```

**Note**: Values are never returned by this endpoint.

---

### `POST /v1/environments/{env_id}/secrets`

**CLI**: `shard secrets set <key> --project <p> --env <e> [--value VALUE]`

Request:
```json
{
  "key": "DATABASE_URL",
  "description": "PostgreSQL connection",
  "value": "postgresql://user:pass@host:5432/db"
}
```

Response `201 Created`: Secret metadata with `latest_version: 1`.

---

### `POST /v1/secrets/{secret_id}/reveal`

**CLI**: `shard secrets reveal <key> --project <p> --env <e> [--no-confirm]`

Request:
```
POST /v1/secrets/{secret_id}/reveal
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "secret_id": "sec_abc123",
  "key": "DATABASE_URL",
  "value": "postgresql://user:pass@host:5432/db",
  "version": 3
}
```

**Important**: This action is always audit-logged by the backend. The CLI should display a warning before calling this endpoint.

---

### `DELETE /v1/secrets/{secret_id}`

**CLI**: `shard secrets delete <key> --project <p> --env <e>`

Request:
```
DELETE /v1/secrets/{secret_id}
Authorization: Bearer <access_token>
```

Response: `204 No Content`

Soft-delete: sets `archived_at` timestamp. Secret no longer appears in normal list responses.

---

## Token Commands

### `GET /v1/orgs/{org_id}/tokens`

**CLI**: `shard tokens list [--org SLUG]`

Request:
```
GET /v1/orgs/{org_id}/tokens
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "items": [
    {
      "id": "...",
      "name": "ci-deploy",
      "token_prefix": "shd_st_k9a2b...",
      "role": "developer",
      "expires_at": "2026-06-20T00:00:00Z",
      "revoked_at": null,
      "created_at": "..."
    }
  ]
}
```

**Note**: `plaintext_token` is NEVER returned after creation.

---

### `POST /v1/orgs/{org_id}/tokens`

**CLI**: `shard tokens create <name> --org SLUG [--project NAME] [--role ROLE] [--expiry DURATION]`

Request:
```json
{
  "name": "ci-deploy",
  "role": "developer",
  "project_id": null,
  "expires_at": "2026-06-20T00:00:00Z"
}
```

Response `201 Created`:
```json
{
  "token": {
    "id": "...",
    "name": "ci-deploy",
    "token_prefix": "shd_st_k9a2b...",
    "role": "developer",
    "expires_at": "2026-06-20T00:00:00Z"
  },
  "plaintext_token": "shd_st_k9a2b3c4d5e6f..."
}
```

**Critical**: The `plaintext_token` is returned ONLY on creation. The CLI must display it immediately with a clear warning that it will not be shown again.

---

### `POST /v1/tokens/{token_id}/revoke`

**CLI**: `shard tokens revoke <id> --org SLUG`

Request:
```
POST /v1/tokens/{token_id}/revoke
Authorization: Bearer <access_token>
```

Response: `204 No Content`

---

## Audit Commands

### `GET /v1/orgs/{org_id}/audit`

**CLI**: `shard audit list [--org SLUG] [--limit N] [--action PATTERN]`

Request:
```
GET /v1/orgs/{org_id}/audit?limit=50&action=secret.reveal
Authorization: Bearer <access_token>
```

Response `200 OK`:
```json
{
  "items": [
    {
      "id": 12345,
      "action": "secret.reveal",
      "resource_type": "secret",
      "resource_id": "sec_abc123",
      "actor_user_id": "...",
      "ip_address": "192.168.1.1",
      "metadata": { "key": "DATABASE_URL", "version": 3 },
      "created_at": "2026-03-20T14:32:01Z"
    }
  ]
}
```

---

## Error Response Contract

All error responses follow this shape:

```json
{
  "error": {
    "code": "validation_error",
    "message": "password must be at least 12 characters"
  }
}
```

CLI error display:
```
Error: password must be at least 12 characters
  Command: shard auth login
  Hint:    Use a password with at least 12 characters.
```

---

## Transport Error Contract

Network/transport errors (timeout, connection refused, DNS failure):
```
Error: failed to connect to API server
  Command: shard secrets list
  Hint:    Check that SHARD_API_URL is correct and the server is running.
```
