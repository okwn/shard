# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in SHARD, please report it by:

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Email the maintainers directly at `security@example.com` with:
   - A description of the vulnerability
   - Steps to reproduce
   - Any potential fixes (optional)

We aim to acknowledge within 48 hours and provide a timeline for remediation.

## Security Model

### Threat Surface

SHARD is a secrets management system. The primary assets to protect are:

1. **Secret values** — encrypted at rest using AES-256-GCM with application-layer encryption
2. **User credentials** — passwords hashed with Argon2id; never stored in plaintext
3. **Access tokens** — short-lived JWTs signed with HMAC-SHA256
4. **Refresh tokens** — opaque, hashed with SHA-256, rotated on every use
5. **Encryption key** — 256-bit key loaded from environment; never hardcoded or logged

### What SHARD Protects Against

- **Database compromise** — secrets are encrypted before writing; raw secret values are never stored
- **Credential stuffing** — rate limiting on login; Argon2id makes brute-force impractical
- **Token replay** — refresh token rotation with replay detection; if a token is used after being rotated, the entire token family is revoked and the attempt is logged
- **Unauthorized disclosure** — RBAC enforced server-side; reveal endpoint is explicitly audit-logged
- **Man-in-the-middle** — TLS expected at deployment boundary; local dev uses localhost
- **Denial of service** — rate limiting on login, refresh, secret reveal, secret create/rotate, and token creation endpoints

### What SHARD Does Not Yet Protect Against

- **Key management** — master encryption key is currently environment-variable only (no KMS)
- **Network-level attacks** — TLS termination assumed to be handled by deployment infrastructure
- **Insider threat** — no break-glass access controls or approval workflows
- **Secret exfiltration** — once decrypted and delivered, secrets are in memory; memory scraping is out of scope
- **Service token theft** — service tokens are long-lived opaque credentials; rotation requires manual revocation
- **Refresh token theft** — if a refresh token is stolen and used before the legitimate user rotates, the attacker gains a valid session

## Security Boundaries

### Backend is Authoritative

The frontend is a UI layer only. All authorization decisions are enforced in the backend API. The frontend must not be trusted to hide or reveal secrets based on client-side checks.

### Encryption Key Scope

The `SHARD_ENCRYPTION_KEY_B64` environment variable contains the master encryption key. This key encrypts all secret values. If this key is lost, encrypted secrets cannot be recovered.

### Audit Logs Do Not Contain Secrets

Audit log entries must never include secret plaintext values. The `metadata` field in audit records is validated in code — reviewers should flag any audit entries that include sensitive values.

## Development Guidelines

- Never commit real credentials, keys, or secrets to the repository
- Use `.env.example` files as templates; never create real `.env` files in git
- All security-relevant changes should be reviewed by at least one other person
- Security tests (encryption, authentication, RBAC) must not be skipped in CI

## Reporting Timeline

| Response | Timeline |
|----------|---------|
| Acknowledge report | 48 hours |
| Initial assessment | 5 business days |
| Fix timeline (if accepted) | Varies by severity |
| Public disclosure | Coordinated with reporter |
