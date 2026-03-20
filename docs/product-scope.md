# Product Scope

## What SHARD is

SHARD is a team secrets platform for small engineering organizations. It is built to store environment variables, API keys, service tokens, and other deployment-critical configuration in a way that is encrypted, access-controlled, and auditable.

The product goal is straightforward:

- teams should be able to store secret material without leaving plaintext in the database
- access should be limited by organization, project, environment, and role
- sensitive actions should leave an audit trail
- the system should be maintainable by engineers who care about security and operational clarity

## What SHARD is not

SHARD is not:

- a personal password manager
- a note-taking system
- a generic document vault
- a developer toy app that treats security as a UI theme

The repository should continue to reflect these boundaries. If a feature does not improve secure team secret storage, access control, auditability, or operational integration, it is outside current scope.

## Primary users

- `Owner`: accountable for organization setup, membership control, and security-sensitive administration
- `Admin`: manages projects, environments, and operational access for a team
- `Developer`: writes and rotates secrets needed to build and run services
- `Viewer`: can inspect metadata and limited workspace state, but should not change secret material

## Core domain objects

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

## Scope for the separate MVP

The runnable `shard-mvp` folder exists to prove the core system shape without pretending the production platform is already complete.

Included in the MVP:

- email/password authentication
- Argon2id password hashing
- JWT access tokens with rotating refresh tokens
- org membership roles
- projects and environments
- encrypted secret storage and versioning
- secret reveal with audit logging
- service token issuance and revocation
- local development with PostgreSQL, Redis, backend, and frontend

Explicitly deferred beyond the MVP:

- SSO and external identity providers
- SCIM or directory sync
- customer-managed KMS integration
- approval workflows and break-glass access
- agent-side secret injection and CLI tooling
- fine-grained project-scoped inheritance rules
- enterprise retention and compliance controls

## Production intent

The production SHARD platform should grow from the MVP by tightening trust boundaries, expanding operational controls, and extracting reusable packages rather than rewriting the system. The repository layout is meant to support that path from the start.
