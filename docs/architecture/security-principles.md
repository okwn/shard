# SHARD Security Principles

## Defaults

- Secret values are encrypted in the application layer before database persistence.
- Passwords are hashed with Argon2id and optional peppering.
- Access tokens are short-lived JWTs.
- Refresh tokens are opaque, hashed at rest, and rotated on every use.
- Role checks are evaluated in a single policy module instead of being duplicated in handlers.
- Audit events are emitted for secret creation, rotation, reveal, token creation, and auth lifecycle events.

## Threat model assumptions

The MVP assumes:

- PostgreSQL and Redis are private services on a trusted network segment for local development.
- TLS termination is handled by the deployment layer in non-local environments.
- A 32-byte encryption key and a separate JWT signing key are provisioned through environment variables.
- Operators should not be able to retrieve plaintext secret material from the database alone.

## Security-sensitive code paths

- `backend/internal/crypto` owns AES-256-GCM usage.
- `backend/internal/auth` owns Argon2id and JWT/refresh token primitives.
- `backend/internal/authz` owns role to action mapping.
- `backend/internal/services/secret_service.go` owns encryption, versioning, and audit hooks.
- `backend/internal/services/auth_service.go` owns refresh token rotation and cookie issuance.

## Operational guidance

- Never commit real encryption keys, JWT keys, or database credentials.
- Rotate the master encryption key only through a planned migration strategy; the MVP stores `key_version` to support that later.
- Treat service tokens as machine credentials and store only their hash and visible prefix.
- Keep audit logs append-only at the application layer.
