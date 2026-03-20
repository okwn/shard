# ADR 0001: Monorepo Layout And MVP Boundary

## Status

Accepted

## Context

SHARD needs to support a runnable first product while leaving room for shared libraries, infrastructure definitions, and additional applications later. Starting with a single flat app directory would make the MVP fast to begin but would force a structural migration as soon as the platform grows.

## Decision

Use a root monorepo with these stable top-level directories:

- `docs`
- `infra`
- `scripts`
- `apps`
- `packages`
- `shard-mvp`

Keep `shard-mvp` as a deliberately separate runnable slice instead of pretending it is already the final production topology.

## Consequences

Positive:

- the MVP can move quickly without blocking on full platform design
- future shared packages have an obvious home
- architecture and threat-model documents can describe the long-term product, not only the MVP

Negative:

- some documentation exists at both root and MVP level
- the repository contains boundaries that are forward-looking rather than fully populated today

## Why this is acceptable

The duplication cost is smaller than the cost of rewriting repository structure once the product expands. For an infra/security product, clear boundaries early are worth the extra discipline.
