# KNOWN_GAPS

This document lists features and capabilities that are **not yet implemented** in shard-mvp. This is not a wishlist — these are deliberate gaps that are intentionally deferred or partially implemented but not production-ready.

Treat each of these as a distinct engineering effort with its own security, UX, and operational implications.

---

## Identity and Access Management

### SSO / SAML / OIDC
**Status:** Not implemented

SHARD has no support for external identity providers. Authentication is email + password only. Enterprise teams using Okta, Azure AD, Google Workspace, or any SAML/OIDC provider cannot integrate SHARD into their existing identity infrastructure.

**Impact:** Cannot be used by teams that mandate SSO. All users must have separate SHARD passwords.

---

### MFA (TOTP)
**Status:** Not implemented

There is no second-factor authentication. A compromised password grants full access to all of a user's organizations, projects, and secrets.

**Impact:** Account compromise equals org compromise. No protection against password reuse attacks or credential theft.

---

### Break-Glass Access
**Status:** Not implemented

No emergency access mechanism for incident response. If a user's account is compromised or a legitimate user needs temporary elevated access during an incident, there is no procedure or mechanism for time-limited elevated access.

**Impact:** No defense against insider threats or incident response scenarios requiring temporary access escalation.

---

## Key Management

### KMS Integration
**Status:** Not implemented

The master encryption key (`SHARD_ENCRYPTION_KEY_B64`) is stored as a base64-encoded environment variable. There is no integration with AWS KMS, Google Cloud KMS, HashiCorp Vault, or any external key management service.

**Implications:**
- Key rotation requires manual process and downtime
- No key audit trail (who accessed the key, when)
- Lost key means permanent data loss (all secrets become unrecoverable)
- No envelope encryption (each secret encrypted with the same key)

**Impact:** Cannot be used in environments with strict key management compliance requirements (SOC 2, PCI-DSS, HIPAA).

---

### Automatic Secret Rotation
**Status:** Not implemented

Secrets must be rotated manually through the API or CLI. There is no scheduled rotation, no rotation policies, and no alerts for stale secrets.

**Impact:** Secrets can age indefinitely. Rotation compliance must be enforced procedurally, not technically.

---

### Per-Secret Access Policies
**Status:** Not implemented

RBAC operates at the **organization → project → environment** hierarchy. There is no way to grant access to a single secret within an environment to a specific user or role without granting access to all secrets in that environment.

**Impact:** Over-permission is the default. Fine-grained access control requires coarser environment isolation.

---

## CLI

### OS Keychain Credential Storage
**Status:** Partially implemented (not secure)

CLI credentials are stored in plaintext JSON at `~/.config/shard/credentials.json`. The file contains the user's access token and org context. While the access token is a short-lived JWT (15 minutes), the refresh token lifecycle is browser-cookie-based, not CLI-based, so the CLI's stored credential approach is incomplete.

**Impact:** The credentials file should be encrypted using OS-native secret storage (DPAPI on Windows, Keychain on macOS, libsecret on Linux). This is a security gap in the CLI's credential handling.

---

### Service Token Authentication
**Status:** Not implemented

The CLI authenticates via user login (`shard auth login`). There is no way to authenticate as a service account using a `shd_st_` API token. CI/CD pipelines cannot use the CLI without a user session.

**Impact:** Automation must use the raw API, not the CLI. No secret injection workflow via CLI in CI.

---

## API / Backend

### Refresh Token Reuse Revocation (Incomplete)
**Status:** Partially implemented

Refresh token rotation creates a new token family member and marks the old one as used. However, if a rotated token is reused (potential token reuse attack), the system logs a warning but does **not** revoke the entire token family. All tokens in the family should be immediately invalidated upon reuse detection.

**Impact:** A token reuse attack may not be fully contained.

---

### Secret Version History Endpoint
**Status:** Not implemented

`GET /v1/secrets/{id}/versions` does not exist. The `secret_versions` table stores all historical ciphertexts, but there is no API endpoint to retrieve them. The frontend cannot display version history.

**Impact:** Users cannot see when a secret was rotated or revert to a previous version.

---

### Invitation Email Flow
**Status:** Not implemented

The `POST /v1/orgs/{orgID}/members/invite` endpoint creates an invitation record in the `invitations` table. However:
- No email is sent (the email field is stored but not used)
- No invitation acceptance endpoint
- No way for a user to accept an invitation

**Impact:** New team members cannot self-serve org membership. Admins must manually add members via direct database inserts or future admin tooling.

---

### Member Removal
**Status:** Not implemented

There is no endpoint or UI to remove a member from an organization. Role changes are supported (`PATCH /v1/orgs/{orgID}/members/{memberID}`) but removal is not.

**Impact:** Departed team members retain org access until manually removed via database access.

---

### Token Expiry Enforcement for Service Tokens
**Status:** Unverified

Service tokens can be created with an optional `expires_at` timestamp. However, the service token validation path has not been independently verified to enforce expiry. The middleware (`internal/middleware/auth.go`) currently only handles user JWTs, so service token validation is not yet wired into the request lifecycle.

**Impact:** Service tokens created with expiry may not be rejected after expiry until the next code audit confirms expiry enforcement.

---

## UX / Frontend

### Project and Environment Create Forms
**Status:** Not implemented (backend exists)

The backend has `POST /v1/orgs/{orgID}/projects` and `POST /v1/projects/{projectID}/environments`. The frontend has no "New Project" or "New Environment" forms. Users can only work with seed data.

---

### Secret Version History UI
**Status:** Not implemented (backend missing endpoint)

SecretDetailPage shows the current version only. No version timeline or diff view between versions.

---

### Dark Mode
**Status:** Not implemented

CSS variables are defined for theming but only light mode values exist. No dark mode toggle, no `prefers-color-scheme` detection.

---

### Audit Log Filtering UI
**Status:** Not implemented

AuditLogPage lists all entries without filtering. No filter by action type, actor, date range, or resource.

---

## Operational

### Backup and Restore
**Status:** Not documented

No documented procedure for backing up PostgreSQL data including the implications for encryption key backup. A backup of the database without the corresponding `SHARD_ENCRYPTION_KEY_B64` is useless; a backup with the key is a full compromise.

**Impact:** No recovery procedure exists for data loss scenarios.

---

### Metrics and Observability
**Status:** Not implemented

No Prometheus metrics endpoint, no structured logs beyond JSON to stdout, no distributed tracing.

**Impact:** No visibility into service health, request latency, error rates, or security-relevant metrics (e.g., failed reveal attempts, unusual access patterns).

---

### Multi-Region / Data Residency
**Status:** Not designed

No concept of data residency, multi-region deployment, or read replicas for latency. All data lives in a single PostgreSQL instance.

---

## Summary Table

| Gap | Severity | Effort |
|-----|----------|--------|
| MFA (TOTP) | Critical | High |
| SSO / OIDC | Critical | High |
| KMS integration | Critical | High |
| OS keychain (CLI) | High | Medium |
| Automatic secret rotation | High | Medium |
| Refresh token reuse revocation | High | Low |
| Secret version history API + UI | High | Medium |
| Invitation email flow | High | Medium |
| Member removal | Medium | Low |
| Service token auth (CLI) | Medium | Medium |
| Per-secret policies | Medium | High |
| Break-glass access | Medium | High |
| Project/env create UI | Medium | Low |
| Metrics and observability | Medium | Medium |
| Dark mode | Low | Medium |
| Audit log filtering UI | Low | Low |
| Backup procedure | Medium | Low |
