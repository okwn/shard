# SHARD MVP Scope

## Implemented in this repository

- Team-oriented user authentication.
- Single-step organization bootstrap on first registration flow.
- Org-scoped memberships with four roles.
- Project and environment management.
- Secret storage with immutable versions.
- Secret reveal with audit logging.
- Service token issuance and revocation.
- Redis-backed rate limiting on auth-sensitive flows.

## Intentionally deferred

- SSO, SCIM, and external identity providers.
- Break-glass workflows and approval chains.
- KMS/HSM-backed envelope key management.
- Project-scoped membership inheritance.
- CLI and agent-side secret injection.
- Secret search indexing and bulk import.

## MVP guardrails

- Do not weaken encryption or token handling for convenience.
- Keep secret values out of logs, metrics, and audit metadata.
- Treat service token material as one-time view only.
