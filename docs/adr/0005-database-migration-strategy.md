# ADR 0005: Database Schema Migration Strategy

## Status

Accepted

## Context

SHARD will evolve its data model as features ship. The team needs a predictable, reversible way to evolve the PostgreSQL schema without risking data loss or extended downtime during migrations. The approach must work in local development and in future CI/CD pipelines.

## Decision

Use embedded SQL migrations with a sequential migration file naming convention:

- migrations live in `backend/migrations/`
- each file is named `NNN_description.sql` where NNN is a zero-padded sequential number
- migrations run in ascending order on startup and are tracked in a `schema_migrations` table
- migrations are embedded in the Go binary for deployment consistency
- rollback is not automated; use forward migrations to fix issues

Migration constraints:

- every migration must be idempotent or clearly marked as non-idempotent
- do not drop columns in the same migration that stops using them; use a deprecation cycle
- adding nullable columns or new tables is preferred over altering existing columns
- index creation should include `CONCURRENTLY` for production deployments

## Consequences

Positive:

- migrations are version-controlled alongside application code
- sequential naming prevents out-of-order execution
- embedded migrations simplify deployment (no separate migration tooling)
- `schema_migrations` table provides clear audit of what has run

Negative:

- embedded migrations increase binary size slightly
- sequential numbering requires coordination when multiple branches add migrations
- rollback responsibility falls to operators, not the migration system

## Alternative considered

Flyway and golang-migrate were considered. Both require additional tooling in the deployment pipeline. Embedding migrations keeps the MVP self-contained and avoids a build dependency on migration tooling.
