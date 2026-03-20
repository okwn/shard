# ADR 0004: Audit Logging Strategy

## Status

Accepted

## Context

SHARD must provide an audit trail for security-sensitive actions. This serves two purposes: operational visibility into who did what, and a forensic record if something goes wrong. The audit log itself must not become a leakage vector for secrets or a performance bottleneck.

## Decision

Emit application-layer audit events for:

- authentication lifecycle: login, logout, registration, refresh
- token lifecycle: service token creation, service token revocation
- secret lifecycle: secret creation, secret rotation, secret reveal
- membership lifecycle: membership creation, role change, membership removal
- organization changes: ownership transfer

Store audit records in PostgreSQL with these fields:

- `id`: UUID
- `org_id`: which organization the action targeted
- `actor_id`: user or service token that performed the action
- `actor_type`: `user` or `service_token`
- `action`: namespaced action string (e.g., `secret.reveal`, `token.create`)
- `target_type`: type of resource acted upon
- `target_id`: identifier of the resource
- `metadata`: JSON blob with non-sensitive action context (IP, user agent, project ID, env ID)
- `created_at`: timestamp

Secret values never appear in audit metadata. Reveal events record that a reveal happened, who requested it, and when, but not the plaintext value.

## Consequences

Positive:

- centralized audit trail tied to org and actor
- structured metadata enables filtering and alerting
- append-only semantics at the application layer
- separation of secret values from audit context

Negative:

- audit writes add latency to sensitive operations
- large organizations may generate significant audit volume
- application-layer audit can be bypassed by a compromised backend

## Follow-up

Production hardening should consider:

- audit log integrity controls (write-once storage, hash chaining)
- export pipeline to external SIEM or log aggregation
- retention policy configuration
- anomaly alerting on reveal patterns
