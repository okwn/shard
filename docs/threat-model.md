# Threat Model

## Protected assets

The highest-value assets in SHARD are:

- plaintext secret values in transit through the backend
- encryption keys used to protect secret values at rest
- JWT signing keys
- refresh tokens and service tokens
- audit logs that describe sensitive actions
- membership and role data that controls access

## Assumptions

- local development runs on a trusted workstation
- TLS termination is provided by deployment infrastructure outside the MVP
- database and Redis are not publicly exposed
- operators with database access do not automatically have application encryption keys

These assumptions reduce complexity for the MVP, but they are not a substitute for production controls.

## Likely attackers

- external attacker targeting exposed auth endpoints
- attacker with a stolen database snapshot
- attacker with a stolen refresh token or service token
- malicious or over-privileged insider
- compromised CI runner or build environment
- attacker exploiting weak logging, telemetry, or error handling that leaks secrets

## Main attack surfaces

## Authentication endpoints

Risk:

- brute force login attempts
- credential stuffing
- refresh token replay

Mitigations:

- Redis-backed rate limiting
- short-lived access tokens
- refresh token rotation
- hashed refresh tokens at rest

Gaps to close later:

- family-wide refresh token revocation on reuse detection
- stronger anomaly detection

## Secret storage path

Risk:

- plaintext persistence by mistake
- encryption handled outside a dedicated module
- scope confusion leading to wrong secret access

Mitigations:

- dedicated crypto module
- AES-256-GCM encryption before database write
- secret versioning in immutable rows
- centralized service-layer logic for create, rotate, and reveal

## Authorization failures

Risk:

- privilege checks spread across handlers
- accidental reveal or write permissions granted to the wrong role
- project/environment access bypass via direct identifier use

Mitigations:

- centralized RBAC policy
- service-layer membership lookup before sensitive actions
- project/environment scope validation

## Token leakage

Risk:

- service token copied into logs or shell history
- refresh token theft from an insecure client
- access token persistence in browser storage

Mitigations:

- service tokens are shown only once and stored hashed
- refresh tokens are issued as HttpOnly cookies
- frontend keeps access tokens in memory only

## Logging and observability

Risk:

- plaintext secrets written to logs
- sensitive metadata overexposed in audit entries
- error responses exposing internal state

Mitigations:

- structured logging
- audit logs record action metadata, not secret values
- transport errors normalized at the API boundary

## Infrastructure and supply chain

Risk:

- compromised images or dependencies
- leaked env files
- over-broad developer access to deployment secrets

Mitigations:

- explicit `.env.example` files with no real secrets
- separate MVP runtime boundary
- planned progression toward stricter deployment and key management controls

## Most serious compromise paths

The most damaging realistic failure cases are:

1. application encryption key compromise
2. authorization bug that allows unauthorized secret reveal
3. service token leakage with excessive scope
4. plaintext secret exposure through logs or debugging paths

Those paths should stay at the center of implementation decisions. If a new feature increases complexity in these areas, it needs a clear security argument.
