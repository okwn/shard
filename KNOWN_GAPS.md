# SHARD Known Gaps

This document describes known gaps, limitations, and intentionally deferred work in the SHARD project.

## Critical Gaps

### 1. Go Not Available for Testing

**Gap:** Go 1.23+ is not installed. Cannot run `go build`, `go test`, `go mod tidy`.

**Impact:** All Go code is written but unverified. Cannot confirm compilation or test correctness.

**Workaround:** Manual code review required before running in Go environment.

**Status:** Environmental limitation.

---

### 2. Service Token RBAC — FIXED

**Status:** This gap was resolved in the RBAC refactor. Service tokens are now first-class actors with explicit `ActorType` discrimination and `TokenScope` for project/org scoping. See `backend/internal/rbac/rbac.go` for the implementation.

---

## Protocol Gaps

### 3. Envelope Format Inconsistency

**Gap:** `packages/shard-protocol/` uses a simplified envelope (nonce + ciphertext only), while `crypto/methods/envelope/` uses full format with magic bytes.

**Impact:** SDK and backend use different envelope formats. Wire protocol is not fully consistent.

**Status:** Known discrepancy. Migration path documented in `packages/shard-protocol/AGENT_GUIDE.md`.

---

### 4. No Formal Wire Protocol Versioning

**Gap:** The SHARD envelope format has version byte (1) but no explicit wire protocol versioning mechanism.

**Impact:** Adding new features to the wire format requires careful backward compatibility handling.

**Status:** Implicit versioning only. No explicit negotiation protocol.

---

### 5. NIST KeyWrap 256-bit KAT Unverified

**Gap:** The 256-bit AES KeyWrap test vector in `crypto/test-vectors/keywrap/vectors.json` is flagged as suspicious (too short compared to expected 40 bytes).

**Impact:** Cannot verify KeyWrap implementation against reference without Go environment.

**Status:** Needs verification in Go 1.23+ environment.

---

## SDK Gaps

### 6. Go SDK — XChaCha20 Partial

**Gap:** XChaCha20-Poly1305 may be registered but not fully implemented in the Go SDK protocol layer.

**Status:** Needs verification.

---

### 7. JS SDK — XChaCha20 Implemented ✅

**Status:** XChaCha20-Poly1305 is now fully implemented in JS SDK using `@noble/ciphers/chacha`.

**Impact:** JS SDK now supports both AES-256-GCM and XChaCha20-Poly1305 for client-side encryption.

**Notes:** Marked as fully implemented (2026-03-20).

---

### 8. JS SDK — KeyWrap Implemented (Experimental) ✅

**Status:** AES-256-KeyWrap is now implemented in JS SDK using `@noble/ciphers/aes` ECB mode.

**Impact:** Key wrapping workflows available in JS for development/testing purposes.

**Notes:** Marked experimental - Go SDK is authoritative for production KeyWrap use cases.

---

### 9. JS SDK — No Streaming Encryption

**Gap:** Streaming encryption for large values not implemented.

**Status:** Not designed.

---

### 10. No Service Account Token Support (JS SDK)

**Gap:** JS SDK does not have service token creation/management.

**Status:** Intentionally deferred — focus on user auth first.

---

## Deferred Features (Intentional)

These are not gaps but intentionally deferred post-MVP work:

### 11. KMS-Backed Key Wrapping

**Deferred:** Per-org DEKs wrapped by KEK in Vault Transit or AWS KMS.

**Rationale:** MVP uses single master key for simplicity. KEK/DEK requires external KMS dependency.

**Design:** Documented in `crypto/spec/envelope-encryption.md`.

---

### 12. Multi-Recipient Encryption

**Deferred:** Encrypt once, multiple team members can decrypt.

**Rationale:** MVP assumes single-owner secrets with explicit sharing.

**Design:** Not yet specified.

---

### 13. Automatic Key Rotation

**Deferred:** Background process to re-wrap DEKs with new KEK.

**Rationale:** MVP key rotation requires manual re-encryption of all secrets.

**Design:** Not yet specified.

---

### 14. Detached Metadata Signatures

**Deferred:** Sign envelope metadata separately for authenticity proofs.

**Rationale:** Not needed for MVP.

**Design:** Not yet specified.

---

### 15. Streaming Encryption with Chunk Integrity

**Deferred:** Large secret values with per-chunk authentication.

**Rationale:** MVP secrets are assumed to be small configuration values.

**Design:** Not yet specified.

---

### 16. Rust SDK

**Deferred:** First-class Rust SDK.

**Rationale:** Focus on Go and JS/TS for MVP.

**Status:** Not started.

---

### 17. Python SDK

**Deferred:** First-class Python SDK.

**Rationale:** Focus on Go and JS/TS for MVP.

**Status:** Not started.

---

### 18. SSO / External Identity Providers

**Deferred:** SAML, OIDC integration.

**Rationale:** MVP uses local authentication only.

**Status:** Not started.

---

### 19. Directory Sync / SCIM

**Deferred:** Auto-provision users from external directories.

**Rationale:** MVP manual user management only.

**Status:** Not started.

---

### 20. Approval Workflows / Break-Glass Access

**Deferred:** Multi-party approval for sensitive secret access.

**Rationale:** MVP direct access model only.

**Status:** Not started.

---

### 21. CLI Tooling

**Status:** Implemented in `shard-mvp/cli/`.

The `shard` CLI exists with commands for auth, secrets, org, project, tokens, and audit. See `shard-mvp/cli/SPEC.md` for full command contracts.

**Status:** Implemented (MVP).

---

### 22. Agent-Side Secret Injection

**Deferred:** Daemon that injects secrets into process environment.

**Rationale:** Not designed yet.

**Status:** Not started.

---

### 23. Advanced Tenancy / Compliance Controls

**Deferred:** Data residency, retention policies, compliance reporting.

**Rationale:** MVP single-org model only.

**Status:** Not started.

---

## Security Considerations

### 24. No ciphertext Integrity Check on Storage

**Current:** `key_version` column is always 1 (cosmetic).

**Risk:** Cannot verify which key was used without querying application logic.

**Status:** Known MVP limitation.

---

### 25. Single Master Key for All Secrets

**Current:** All secrets encrypted with same master key.

**Risk:** Compromised master key exposes ALL secrets.

**Mitigation:** Master key stored in environment variable, not in DB.

**Status:** Acceptable for MVP.

---

### 26. No Rate Limiting on Secret Creation

**Current:** No rate limit on secret creation per environment.

**Risk:** Resource exhaustion possible.

**Status:** Should be added before production.

---

### 27. Refresh Token Replay Handling

**Current:** Basic refresh token rotation implemented.

**Risk:** Refresh token replay not fully handled.

**Status:** Known issue — improve in next iteration.

---

## Documentation Gaps

### 28. No Formal API Specification

**Gap:** `docs/openapi.yaml` exists but may be incomplete.

**Impact:** No machine-readable API contract.

**Status:** Needs review and completion.

---

### 29. No Threat Model Document

**Gap:** Security threats not formally documented.

**Impact:** Harder to reason about security boundaries.

**Status:** Should be added before production.

---

### 30. No Migration Guide

**Gap:** No guide for migrating from MVP storage to production key wrapping.

**Impact:** Upgrades will require manual migration planning.

**Status:** Will be created when KEK/DEK is implemented.

---

## Summary

| Category | Count |
|----------|-------|
| Critical gaps | 1 |
| Protocol gaps | 3 |
| SDK gaps (impl) | 5 |
| Deferred features | 13 |
| Security considerations | 4 |
| Documentation gaps | 3 |
| **Total** | **29** |

---

## Priority Fix Order

1. **Go environment** — Unblocks all Go testing
2. **Integration tests** — Validates entire stack
3. **KeyWrap verification** — Cryptographic correctness

---

Last updated: 2026-03-20
