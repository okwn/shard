# Security Assumptions

This document describes SHARD's security model: what it protects, what it assumes about its environment, what it does not protect against, and the trust boundaries between components.

---

## Security Model Overview

SHARD is a secrets management system whose primary asset is **secret values**. The security model is built around three layers:

1. **Encryption at rest** — secret values are AES-256-GCM encrypted in the application layer before being written to PostgreSQL
2. **Access control** — RBAC enforced server-side on every API operation
3. **Audit logging** — every sensitive action is recorded with actor, action, resource, and metadata

---

## What SHARD Protects Against

### Database compromise

**What happens:** An attacker gains read access to the PostgreSQL database.

**SHARD's defense:** Secret values are never stored in plaintext. The database contains only ciphertext produced by AES-256-GCM encryption in the application layer. The encryption key (`SHARD_ENCRYPTION_KEY_B64`) is never in the database.

**Residual risk:** Metadata is not encrypted (secret keys, descriptions, audit log action names, timestamps). An attacker with DB access can see which secrets exist, who accessed them, and when.

---

### Credential stuffing and brute-force attacks

**What happens:** An attacker attempts to log in using stolen credential lists.

**SHARD's defense:** Login rate limiting (default: 5 attempts/minute per IP). Passwords hashed with Argon2id (memory-hard, slow).

**Residual risk:** No MFA. If a password is compromised, the attacker has full access to all of that user's organizations.

---

### Token replay attacks

**What happens:** An attacker intercepts and replays a refresh token.

**SHARD's defense:** Refresh token rotation — every use of a refresh token issues a new one and revokes the old one within a transaction. Token families are tracked; reuse of a rotated token is detected and logged.

**Residual risk:** Token reuse detection logs a warning but does not automatically revoke the remaining token family. See KNOWN_GAPS.md.

---

### Unauthorized secret disclosure

**What happens:** A user attempts to access secrets they don't have permission for.

**SHARD's defense:** RBAC is enforced server-side in the service layer. The frontend does not enforce access control — it only hides UI elements optimistically.

---

### Man-in-the-middle (local development)

**What happens:** An attacker on the same network intercepts traffic.

**SHARD's defense:** Local development uses `http://localhost`. Production deployments are expected to handle TLS termination externally.

**Residual risk:** The Docker Compose setup does not include TLS. In production, TLS must be handled by a reverse proxy (nginx, Caddy, Traefik, cloud load balancer).

---

## What SHARD Does Not Protect Against

### Key management system compromise

If the host system running the backend is compromised, the process memory contains the encryption key. An attacker with process-level access can read the key and decrypt all secrets.

**Mitigation:** Host hardening, container security, memory-scraping defenses (out of scope for MVP).

---

### Insider threat from privileged users

Owners and admins of an organization can create, reveal, and delete all secrets within that organization. SHARD does not implement:
- Break-glass access controls
- Approval workflows for secret access
- Separate audit access from admin access

**Mitigation:** Procedural controls (four-eyes principle, privileged access management) outside SHARD.

---

### Service token theft in CI/CD

Service tokens (`shd_st_...`) are long-lived opaque credentials. They are shown once at creation and stored hashed. If a token is compromised, the attacker has the permissions of that token until it is revoked.

**Mitigation:** Short expiry on service tokens. Manual revocation process.

---

### Secret exfiltration after decryption

Once a secret is decrypted and delivered to a client, SHARD has no control over it. The secret value exists in client memory, logs, or deployment tooling.

**Mitigation:** Client-side best practices (minimal retention, no logging, secure memory handling) — out of SHARD's scope.

---

### Network-level attacks

SHARD assumes TLS termination is handled by deployment infrastructure. It does not implement:
- mTLS between services
- Network policies in Kubernetes
- Service mesh security

**Mitigation:** Deploy within a protected network boundary.

---

## Trust Boundaries

### Frontend is untrusted

The React frontend runs in the user's browser. It performs:
- Optimistic UI updates
- Role-based rendering (hiding/showing elements based on local role knowledge)
- Input validation for UX only

**The backend is always the authoritative source for authorization.** No security decision should ever be made based on frontend state.

### CLI is a thin client

The CLI is a wrapper around the REST API. It stores credentials locally and passes them as Bearer tokens. It does not implement any authorization logic — that is entirely server-side.

### Database is semi-trusted

The PostgreSQL database is trusted to:
- Enforce constraint integrity (unique indexes, foreign keys)
- Serialize transactions correctly
- Store data durably

The database is **not** trusted to:
- Enforce application-level authorization (that is RBAC's job)
- Encrypt data (application-layer encryption is used instead)
- Validate business rules (service layer enforces these)

---

## Encryption Key Assumptions

### Key storage

`SHARD_ENCRYPTION_KEY_B64` is a 32-byte key loaded from an environment variable at startup. It is:
- **Never written to logs** — the structured logger explicitly excludes key values
- **Never stored in the database** — even encrypted, it should not be in PostgreSQL
- **Never transmitted over the network** — not included in API responses or audit logs

### Key rotation

There is no automatic key rotation. Rotating the key requires:
1. Decrypting all existing secret versions with the old key
2. Re-encrypting them with the new key
3. Updating `SHARD_ENCRYPTION_KEY_B64`

This is a planned feature (see TASKS.md) but not yet implemented.

### Key loss

If `SHARD_ENCRYPTION_KEY_B64` is lost, all encrypted secrets are permanently unrecoverable. There is no key escrow, no recovery mechanism, no magic reset.

---

## JWT Assumptions

### Signing key

`SHARD_JWT_SIGNING_KEY_B64` signs access tokens with HMAC-SHA256. It is subject to the same storage and loss implications as the encryption key.

### Token lifetimes

| Token type | Default TTL | Configurable |
|-----------|-------------|-------------|
| Access token (JWT) | 15 minutes | Yes (`SHARD_JWT_ACCESS_TTL`) |
| Refresh token (opaque) | 14 days | Yes (`SHARD_JWT_REFRESH_TTL`) |
| Service token | Never (optional expiry) | Yes (per-token) |

The access token TTL is capped at 24 hours in the validation code regardless of configuration. Refresh tokens cannot exceed 90 days.

### Token storage

- **Access tokens** are short-lived JWTs stored client-side (React state or memory). Not persisted to disk by the frontend.
- **Refresh tokens** are stored as HttpOnly cookies in the browser. The CLI does not implement refresh token flow.

---

## Audit Log Assumptions

### What is logged

Every operation that creates, reads (reveals), rotates, or deletes a secret. Also:
- Token creation and revocation
- Org/project/environment creation and deletion
- Member invitation, role change, and removal
- Login success/failure

### What is NOT logged

- Failed read attempts (secret list without reveal) — not considered sensitive
- Secret values — never logged, not even hashed
- Token values — never logged
- Key material — never logged under any circumstances

### Log integrity

Audit logs are append-only from the application's perspective. There is no `UPDATE` or `DELETE` on the `audit_logs` table. However, the database itself is not immutable — an attacker with DB access could delete or modify logs.

**Mitigation:** Ship audit logs to an external system (SIEM, object storage with immutability) for production deployments.

---

## Dependency Security

### PostgreSQL

PostgreSQL is assumed to be running a patched, supported version. Connection credentials are passed via `SHARD_DATABASE_URL` as an environment variable.

### Redis

Redis is used for rate limiting state. It is not used for primary secret storage. Redis credentials are passed via `SHARD_REDIS_PASSWORD`.

**Note:** Redis does not have built-in authentication by default in the Docker Compose setup (no password). Production deployments must enable `requirepass`.

### Go dependencies

Go dependencies are vendored or managed via `go.mod`. `golangci-lint` runs in CI but there is no automated vulnerability scanning of dependencies (e.g., `govulncheck`). This is a gap for production hardening.

### Frontend dependencies

NPM dependencies are audited via `npm audit` during CI builds. There is no lockfile commit verification beyond what's in `package-lock.json`.

---

## Deployment Security Checklist

Before deploying shard-mvp to production:

- [ ] Set `SHARD_COOKIE_SECURE=true` for HTTPS deployments
- [ ] Enable Redis authentication (`REDIS_PASSWORD` + `requirepass`)
- [ ] Use TLS termination (nginx, cloud LB, or Caddy)
- [ ] Set `SHARD_FRONTEND_ORIGIN` to the actual frontend origin
- [ ] Generate fresh `SHARD_ENCRYPTION_KEY_B64` and `SHARD_JWT_SIGNING_KEY_B64` — do not use development keys
- [ ] Enable PostgreSQL TLS if connecting over a non-private network
- [ ] Configure `golangci-lint` in CI and enforce zero warnings
- [ ] Consider shipping audit logs to an external SIEM
- [ ] Enable Redis persistence (AOF) for rate limiting state recovery
- [ ] Set up backup for PostgreSQL **and** document the encryption key backup procedure together
