# SDK Parity Matrix

## Overview

This document tracks feature parity between the **Go SDK** (`packages/shard-sdk-go/`) and the **JS/TS SDK** (`packages/shard-sdk-js/`).

Go SDK is the authoritative reference implementation. All cryptographic operations must produce identical results across SDKs.

---

## Capability Matrix

| Feature | Go SDK | JS SDK | Status | Notes |
|---------|--------|--------|--------|-------|
| **Protocol Parsing** | | | | |
| Envelope format V1 | ✅ Implemented | ✅ Implemented | **Parity** | Both support header parsing, serialize/deserialize |
| Magic bytes validation | ✅ Implemented | ✅ Implemented | **Parity** | 8-byte "SHARDENV" validation |
| Version handling | ✅ Implemented | ✅ Implemented | **Parity** | Version 1 |
| **Cryptographic Methods** | | | | |
| AES-256-GCM | ✅ Implemented | ✅ Implemented | **Parity** | Nonce: 12 bytes, Tag: 16 bytes |
| XChaCha20-Poly1305 | ✅ Implemented | ✅ Implemented | **Parity** | Nonce: 24 bytes, Tag: 16 bytes |
| AES-256-KeyWrap | ✅ Implemented | ⚠️ Experimental | **Partial** | Deterministic, no nonce |
| **Encryption Features** | | | | |
| AAD (Additional Auth Data) | ✅ Implemented | ✅ Implemented | **Parity** | Binds ciphertext to context |
| Nonce generation | ✅ Implemented | ✅ Implemented | **Parity** | Uses secure random |
| KeyRing + HKDF | ✅ Implemented | ✅ Implemented | **Parity** | Per-org key derivation |
| **Service Tokens** | | | | |
| Token creation | ✅ Implemented | ✅ Implemented | **Parity** | `CreateServiceToken` |
| Token listing | ✅ Implemented | ✅ Implemented | **Parity** | `ListServiceTokens` |
| Token revocation | ✅ Implemented | ✅ Implemented | **Parity** | `Revoke` |
| Token roles | ✅ Implemented | ✅ Implemented | **Parity** | admin, developer, viewer |
| Token prefix display | ✅ Implemented | ✅ Implemented | **Parity** | `shd_st_...xxxx` |
| **API Operations** | | | | |
| Secrets CRUD | ✅ Implemented | ✅ Implemented | **Parity** | Create, List, Reveal, Rotate, Delete |
| Secret versions | ✅ Implemented | ✅ Implemented | **Parity** | List versions |
| Organizations | ✅ Implemented | ✅ Implemented | **Parity** | List, Get |
| Projects | ✅ Implemented | ✅ Implemented | **Parity** | List, Get |
| Environments | ✅ Implemented | ✅ Implemented | **Parity** | List |
| Audit logs | ✅ Implemented | ✅ Implemented | **Parity** | List with filters |
| **Security Features** | | | | |
| Token rotation | ✅ Implemented | ✅ Implemented | **Parity** | Refresh token family rotation |
| Replay detection | ✅ Implemented | ✅ Implemented | **Parity** | ReplacedByID check |
| Rate limiting | ✅ Implemented | ✅ Implemented | **Parity** | Server-side |
| RBAC enforcement | ✅ Implemented | ✅ Implemented | **Parity** | Server-side |

---

## Status Definitions

| Status | Meaning |
|--------|---------|
| **Parity** | Fully implemented in both SDKs, behavior is identical |
| **Gap** | Implemented in Go but not in JS |
| **Partial** | Partially implemented, some features missing |
| **Deferred** | Planned for future, not yet prioritized |
| **N/A** | Not applicable to this SDK |

---

## Priority Roadmap

### Phase 1: Critical Crypto Parity (Completed ✅)

1. ~~**XChaCha20-Poly1305**~~ - Implement in JS SDK
   - Status: ✅ Completed (2024)
   - Impact: Cross-language crypto compatibility for software-only encryption
   - Implementation: Uses `@noble/ciphers/chacha`

2. ~~**AES-256-KeyWrap**~~ - Implement in JS SDK
   - Status: ⚠️ Experimental (2024)
   - Impact: Key wrapping for DEK/KEK workflows
   - Implementation: Pure JS using `@noble/ciphers/aes`
   - Notes: Marked experimental - no native WebCrypto support, pure JS implementation
   - Go SDK remains authoritative for production key wrapping

### Phase 2: Enhanced Features (Medium Priority)

3. **Streaming encryption** - Add to JS SDK
   - Status: Partial (Go has it, JS doesn't)
   - Notes: Large payload handling

4. **Envelope with AAD** - Ensure full parity
   - Status: Parity (JS `decrypt()` properly passes AAD through)
   - Notes: Verified working

### Phase 3: Future Enhancements (Lower Priority)

5. **WebCrypto integration** - Browser-native crypto
   - Status: Deferred
   - Notes: Would improve browser performance but adds complexity

6. **Node.js native addons** - Faster crypto
   - Status: Deferred
   - Notes: Would require native build pipeline

---

## Implementation Notes

### XChaCha20-Poly1305

The JS SDK should implement XChaCha20-Poly1305 using `@noble/ciphers`:

```typescript
// Target API after implementation
const envelope = await encrypt(key, plaintext, {
  algorithm: AlgorithmID.XCHACHA20_POLY1305,
  keyVersion: 1,
  aad: new TextEncoder().encode('secret:my-app:v1'),
});
```

Nonce generation (24 bytes) is already implemented in `nonce.ts`.

### AES-256-KeyWrap

KeyWrap is challenging in pure JS because:
- Web Crypto API doesn't support AES-KW natively
- Requires implementation using existing AES primitives

Options:
1. Pure JS implementation using `@noble/ciphers/aes`
2. Defer to Go SDK as authoritative, note limitation in JS

For MVP, we recommend:
- Mark KeyWrap as "Experimental" in JS SDK
- Document that Go SDK is the authoritative implementation for KeyWrap
- Provide polyfill instructions for Node.js environments with native crypto

---

## Test Vector Sharing

Both SDKs should use shared test vectors for cryptographic verification.

Location: `crypto/test-vectors/`

| Algorithm | Vector File | Go SDK | JS SDK | Status |
|-----------|-------------|--------|--------|--------|
| AES-256-GCM | `aes-gcm.json` | ✅ Verified | ✅ Verified | **Parity** |
| XChaCha20-Poly1305 | `xchacha20.json` | ✅ Verified | ✅ Verified | **Parity** |
| AES-256-KeyWrap | `keywrap.json` | ✅ Verified | ⚠️ Experimental | **Partial** |

See [PROVENANCE.md](../crypto/test-vectors/PROVENANCE.md) for vector provenance details.

---

## SDK Documentation Links

- [Go SDK README](../packages/shard-sdk-go/README.md)
- [JS SDK README](../packages/shard-sdk-js/README.md)
- [Protocol Overview](../docs/sdk-overview.md)
- [Crypto Spec](../crypto/spec/spec.md)

---

## Changelog

| Date | Change | Affects |
|------|--------|---------|
| 2024 | Initial parity matrix | All |
| 2024 | XChaCha20 implementation completed in JS SDK | JS SDK |
| 2024 | AES-256-KeyWrap implementation completed in JS SDK (Experimental) | JS SDK |
| 2024 | AAD support verified parity | Both SDKs |
