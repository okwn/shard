# SHARD Method Identifiers

## Overview

Every encrypted payload in SHARD carries a method identifier in the envelope header. This identifier tells the decryptor which cryptographic algorithm to use. The registry is designed to be stable, sparse, and unambiguous.

## ID Assignment Policy

| Range       | Use                      | Stability   |
|-------------|--------------------------|-------------|
| 0x0000      | Reserved (invalid)        | Never valid |
| 0x0001–0x00FF | Standard methods         | Permanent   |
| 0x0100–0x7FFF | Registered methods      | Permanent   |
| 0x8000–0xBFFF | Reserved for future use  | —           |
| 0xC000–0xDFFF | Private use             | Unstable    |
| 0xE000–0xEFFF | Internal/organizational  | Unstable    |
| 0xF000–0xFFFF | Experimental            | Never prod  |

**Standard range (0x0001–0x00FF)**: These IDs are permanently assigned to algorithms that pass rigorous security evaluation (NIST approval, IETF RFC, academic review). Once assigned, they are never reassigned.

**Registered range (0x0100–0x7FFF)**: Available for additional approved algorithms (post-quantum hybrids, new AEAD modes). Assignment requires specification.

**Private range (0xC000–0xEFFF)**: Organizations deploying private methods (e.g., hardware security module integrations with proprietary modes). These IDs are organization-scoped — the same ID may mean different things in different deployments. Only use in closed systems.

**Experimental (0xF000–0xFFFF)**: Not for production. Used for research and prototyping. May collide across systems.

## Assigned Method IDs

### 0x0001 — AES-256-GCM

**Name**: AES-256-GCM

**Status**: Required (every implementation MUST support)

**Parameters**:
| Field       | Value  |
|-------------|--------|
| Key size    | 32 B   |
| Nonce size  | 12 B   |
| Tag size    | 16 B   |
| Max plaintext | ~64 GB |

**Security level**: 256-bit classical, 128-bit quantum (Grover's algorithm)

**Standard**: NIST SP 800-38D

**Go implementation**: `crypto/cipher.NewGCM` (hardware-accelerated via AES-NI when available)

**Use in SHARD**: Default encryption for all secret values. Fast on modern x86_64 and ARM processors.

**Notes**: Nonces MUST be generated using `crypto/rand`. The same (key, nonce) pair MUST NOT be used twice.

---

### 0x0002 — XChaCha20-Poly1305

**Name**: XChaCha20-Poly1305

**Status**: Recommended (implementations SHOULD support)

**Parameters**:
| Field       | Value  |
|-------------|--------|
| Key size    | 32 B   |
| Nonce size  | 24 B   |
| Tag size    | 16 B   |
| Max plaintext | ~256 GB |

**Security level**: 256-bit classical and quantum

**Standard**: RFC 8439 (IETF ChaCha20-Poly1305 AEAD)

**Go implementation**: `golang.org/x/crypto/chacha20poly1305.NewX`

**Use in SHARD**: Alternative for platforms without AES hardware support (e.g., older ARM, some embedded systems). Preferred when quantum resistance is a requirement.

**Notes**: The extended 24-byte nonce provides better collision resistance than AES-GCM's 12-byte nonce. No hardware dependency.

---

### 0x0003 — AES-256-KeyWrap

**Name**: AES-256-KeyWrap (Simplified)

**Status**: Optional

**Parameters**:
| Field         | Value          |
|---------------|----------------|
| KEK size      | 32 B           |
| Key to wrap   | ≥16 B, multiple of 8 B |
| Output size   | Input size + 8 B |
| Nonce         | None (implicit IV) |
| Integrity     | Built-in (ICV) |

**Security level**: 256-bit

**Standard**: NIST SP 800-38F (Appendix A — Simplified Profile)

**Go implementation**: `crypto/methods/keywrap/` (pure Go, no external deps)

**Use in SHARD**: Wrapping data encryption keys (DEKs) with key encryption keys (KEKs). NOT for general-purpose encryption.

**Notes**: Deterministic — same (KEK, key) always produces the same output. This is intentional for key management scenarios where deterministic output is required.

---

## Method Capability Matrix

| Property                   | 0x0001 AES-GCM | 0x0002 XChaCha20 | 0x0003 KeyWrap |
|----------------------------|-----------------|-------------------|-----------------|
| Authenticated encryption    | Yes             | Yes               | Integrity only  |
| Random nonce required      | Yes             | Yes               | No (no nonce)   |
| Streaming capable          | Yes             | Yes               | No (block)      |
| Hardware accelerated       | AES-NI          | No                | AES-NI          |
| Quantum-resistant          | No              | Yes               | No              |
| Key wrapping               | No              | No                | Yes             |
| Max plaintext per nonce    | ~64 GB          | ~256 GB           | Unlimited       |
| Go stdlib                  | Yes             | No (x/crypto)     | Partial         |

## Adding a New Method

1. Choose an ID from the appropriate range
2. Write the method implementation in `crypto/methods/<name>/`
3. Implement `crypto.Method` interface
4. Add spec to `crypto/methods/<name>/spec.md`
5. Register in `crypto/methods/all/all.go`
6. Add test vectors to `crypto/test-vectors/<name>.json`
7. Update this document with the new ID

**For standard range IDs (0x0001–0x00FF)**: Submit for review first. Provide:
- Full specification (NIST SP, IETF RFC, or academic paper)
- Security analysis (at minimum: IND-CPA, INT-CTXT)
- Go reference implementation
- Test vectors from the specification source

## Resolving Method IDs at Runtime

The method registry maps IDs → implementations. All SHARD implementations MUST use the registry to dispatch, not switch on IDs directly:

```go
// Correct:
method, ok := registry.Get(id)
if !ok { return ErrUnknownAlgorithm }

// Incorrect:
switch id {
case 0x0001: return decryptAES(key, nonce, ct, aad)
case 0x0002: return decryptChaCha(key, nonce, ct, aad)
// ...
}
```

Direct switching bypasses the registry and makes it impossible to add new methods without modifying dispatch code.

## ID Evolution and Deprecation

A method ID is NEVER deprecated or reassigned. If a method is found to be insecure, it is flagged in documentation and implementations SHOULD refuse to use it, but the ID remains registered and rejected.

Example: If AES-256-GCM were broken (it is not), implementations would be updated to reject `0x0001` for new operations while still accepting it for decryption of legacy payloads during a migration period.

## Experimental Methods (0xF000–0xFFFF)

These are explicitly excluded from the stability guarantee. They may be used in:
- Research environments
- Internal testing
- Ephemeral key management systems

They MUST NOT be used for:
- Production secret storage
- Long-term key escrow
- Any system where algorithm choice is out of operator control
