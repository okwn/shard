# SHARD Outstanding Tasks

This document lists outstanding tasks and known work items across the SHARD project.

## High Priority

### JS/TS SDK AAD Support

The JS SDK (`packages/shard-sdk-js/`) does not support AAD (Additional Authenticated Data) in encryption because `@noble/ciphers` AES-GCM doesn't expose AAD parameters.

**Status:** Blocked — needs either:
1. Alternative library that supports AES-GCM with AAD
2. Manual implementation using Web Crypto API with different approach
3. Different cipher mode that supports AAD

**Files affected:**
- `packages/shard-sdk-js/src/crypto/encrypt.ts`
- `packages/shard-sdk-js/tests/crypto.test.ts`

**Expected:** `encrypt(key, plaintext, { aad })` should work without throwing.

---

### Service Token RBAC Extension

`rbac.Check` does not accept token role directly when `actor.UserID == ""` (service token scenario).

**Status:** Completed (Session 16)

**Implemented:**
1. Added `rbac.EffectiveRole(ctx, queries, actor, organizationID)` that returns role from membership (user tokens) or `actor.TokenRole` (service tokens)
2. Added `rbac.CheckActor(ctx, queries, actor, organizationID, action)` convenience function combining EffectiveRole + Check
3. Added `rbac.Actor` struct with `UserID` and `TokenRole` fields
4. Updated all services to use `EffectiveRole`/`CheckActor`:
   - `secrets/service.go`: Create, List, Reveal, Rotate, Delete, ListVersions, loadScope
   - `projects/service.go`: Create, List, Update
   - `environments/service.go`: Create, List
   - `tokens/service.go`: Create, List, Revoke
   - `orgs/service.go`: InviteMember, ListMembers, AssignRole
   - `audit/service.go`: ListForActor

**Remaining:**
- Call `UpdateAPITokenLastUsed` after successful service token auth (separate item)

**Files affected:**
- `shard-mvp/backend/internal/rbac/rbac.go` (added EffectiveRole, CheckActor, Actor struct)
- All service files updated to use new helpers

---

### Go SDK XChaCha20 Support

The Go SDK (`packages/shard-sdk-go/`) registers XChaCha20-Poly1305 but may not fully implement it.

**Status:** Needs verification

**Files to check:**
- `packages/shard-sdk-go/protocol/protocol.go`
- `packages/shard-sdk-go/protocol/methods.go`

---

## Medium Priority

### JS/TS SDK XChaCha20 Implementation

Algorithm ID is registered but encryption is not implemented.

**Status:** Pending

**Files affected:**
- `packages/shard-sdk-js/src/crypto/encrypt.ts`

---

### JS/TS SDK KeyWrap Implementation

AES-256-KeyWrap is registered but not implemented.

**Status:** Pending

**Files affected:**
- `packages/shard-sdk-js/src/crypto/encrypt.ts`

---

### Update Service Token Auth Call Chain

When service tokens authenticate, `UpdateAPITokenLastUsed` should be called to track usage.

**Status:** Pending

**Files affected:**
- `shard-mvp/backend/internal/auth/tokens.go`
- `shard-mvp/backend/internal/middleware/auth.go`

---

## Lower Priority / Future

### Rust SDK (`packages/shard-sdk-rust/`)

Not started.

**Needed:**
- AES-GCM, XChaCha20-Poly1305 implementations
- SHARD envelope format parser/serializer
- HTTP client with retry
- All domain resource clients

---

### Python SDK (`packages/shard-sdk-python/`)

Not started.

**Needed:**
- Same feature parity as Go and JS SDKs
- Use `cryptography` library for AES-GCM
- Use `cryptography` library for XChaCha20

---

### Streaming Encryption

Streaming encryption for large secret values.

**Status:** Not designed

**Considerations:**
- Chunk-level integrity (each chunk authenticated)
- Random access support (for large files)
- SHARD envelope format variant for streaming

---

### KMS-Backed Key Wrapping

Production key management using Vault Transit or AWS KMS.

**Status:** Design in `crypto/spec/envelope-encryption.md`

**Needed:**
- KEK/DEK model
- Per-org DEKs
- Key rotation without re-encryption
- Hardware security module integration

---

### Multi-Recipient Encryption

Ability to encrypt a secret such that multiple recipients can decrypt.

**Status:** Not designed

**Use case:** Team secrets accessible by multiple people.

---

### Automatic Key Rotation Protocol Helpers

Tools to help with key rotation workflows.

**Status:** Not designed

**Needed:**
- Re-wrap DEKs with new KEK
- Track which key version encrypted which secret
- Background rotation workers

---

### Detached Metadata Signatures

Sign envelope metadata separately from ciphertext.

**Status:** Not designed

**Use case:** Prove envelope authenticity without revealing contents.

---

### Advanced Key Lifecycle

Full key lifecycle management beyond rotation.

**Status:** Not designed

**Needed:**
- Key revocation
- Key expiration
- Key derivation paths
- Key compromise recovery

---

## Documentation Tasks

### Complete SHARD Protocol Specification

The protocol specs in `crypto/spec/` need completion.

**Status:** Partial

**Needed:**
- `spec.md` — Core specification (exists, review for completeness)
- `envelope-v1.md` — Envelope format (exists)
- `key-model.md` — Key hierarchy (exists)
- `compatibility.md` — Cross-version compatibility (exists)
- `method-ids.md` — Method ID registry (exists)
- `envelope-encryption.md` — Key wrapping design (exists)

---

### SDK Examples

More comprehensive examples needed.

**Status:** Basic examples exist

**Needed:**
- Go SDK: Full CRUD workflow example
- JS SDK: React/Node usage example
- Crypto-only examples showing key derivation

---

## Testing Tasks

### Go Tests (Cannot Run)

Go is not available in this environment. All Go code is written but unverified.

**Status:** Blocked

**When Go is available:**
```bash
cd shard-mvp && go test -v ./backend/internal/...
cd packages/shard-protocol && go test -v
cd packages/shard-sdk-go && go test -v ./...
```

---

### Integration Tests

End-to-end integration tests with real PostgreSQL and Redis.

**Status:** Not implemented

**Command (when Go available):**
```bash
./scripts/run-integration-tests.sh
```

---

### NIST SP 800-38F KeyWrap KAT Verification

The 256-bit AES KeyWrap test vector in `crypto/test-vectors/keywrap/vectors.json` is flagged as suspicious (too short).

**Status:** Unverified — needs Go environment to verify against reference implementation

---

## Architecture Tasks

### Migrate Go SDK to crypto/methods/envelope

The Go SDK currently uses `packages/shard-protocol/` which has a simplified envelope format. Should migrate to use `crypto/methods/envelope/` for consistency.

**Status:** Not started

---

### Remove packages/shard-protocol Duplication

`packages/shard-protocol/` and `packages/shard-sdk-go/protocol/` overlap. Consider consolidating.

**Status:** Not analyzed

---

## Environment Setup

### Docker Compose for Full Testing

Set up complete test environment with PostgreSQL and Redis.

**Status:** Partial (shard-mvp has docker-compose, but not SDK testing)

---

## Summary Table

| Task | Priority | Status |
|------|----------|--------|
| JS SDK AAD Support | High | Blocked |
| Service Token RBAC | High | Completed |
| Go SDK XChaCha20 | Medium | Needs Verify |
| JS SDK XChaCha20 | Medium | Pending |
| JS SDK KeyWrap | Medium | Pending |
| UpdateLastUsed Call | Medium | Pending |
| Rust SDK | Lower | Not Started |
| Python SDK | Lower | Not Started |
| Streaming Encryption | Lower | Not Designed |
| KMS Key Wrapping | Lower | Design Exists |
| Multi-Recipient | Lower | Not Designed |
| Integration Tests | Medium | Not Implemented |
| KeyWrap KAT Verify | Medium | Blocked (Go) |
| Go SDK → crypto/migrate | Lower | Not Started |
