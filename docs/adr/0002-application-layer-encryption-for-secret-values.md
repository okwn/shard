# ADR 0002: Application-Layer Encryption For Secret Values

## Status

Accepted

## Context

SHARD stores high-value secret material. Relying only on database-level controls or disk encryption would leave too much exposure if a database snapshot or privileged database access were obtained. The product needs a stronger default guarantee: the database should not hold plaintext secret values.

## Decision

Encrypt secret values in the backend application layer before persistence using AES-256-GCM. Store:

- ciphertext
- nonce
- key version
- immutable secret version metadata

Keep encryption logic in a dedicated crypto module. Do not spread encryption operations across handlers or SQL code.

## Consequences

Positive:

- a database compromise alone should not reveal plaintext secrets
- crypto logic is easier to test and audit when isolated
- key versioning can be introduced without redesigning the whole data model

Negative:

- key management becomes an application concern
- rotation strategy must be planned rather than improvised
- the backend becomes the critical trust point for plaintext handling

## Follow-up implications

- production SHARD should move toward external key management or envelope encryption
- audit and logging paths must stay disciplined so plaintext never escapes during reveal or rotation flows
- recovery and rotation procedures need explicit operational documentation before production use
