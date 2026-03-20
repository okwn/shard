# Planned Future Methods

This document tracks cryptographic methods that are intentionally deferred or under research. These are NOT implemented — this is a planning artifact.

## Considered but Not Implemented

### Post-Quantum Methods

**Status: Research/Deferred**

The following post-quantum algorithms are being monitored for standardization:

| Algorithm | NIST Level | Status | Notes |
|-----------|-----------|--------|-------|
| ML-KEM (Kyber) | Level 1–5 | Standardized (2024) | Hybrid encryption with AES-GCM preferred for transition |
| ML-DSA (Dilithium) | Level 2–5 | Standardized (2024) | Signature only — not relevant for SHARD envelope |
| SPHINCS+ | Level 1–5 | Standardized (2024) | Large signatures; not needed for SHARD |

**SHARD approach for post-quantum**: Hybrid encryption in V2 envelope format:
```
V2 envelope = [X25519 key exchange] + [AES-256-GCM encrypted DEK] + [ML-KEM wrapped DEK]
```

This provides:
- Classical security from AES-256-GCM (for current adversaries)
- Quantum security from ML-KEM (for future adversaries)
- No worst-case security degradation

Implementation would require a new `crypto/methods/hybrid-aes-mlkem/` package and V2 envelope format.

### AES-256-GCM-SIV

**Status: Deferred**

From RFC 8452. Provides nonce-reuse misuse resistance — if the same nonce is accidentally used twice, ciphertext remains protected (deterministic but non-revealing).

Not implemented because:
- Nonce reuse is already prevented by using `crypto/rand` for nonce generation
-额外的 16-byte overhead per ciphertext
- Better to fix the nonce generation root cause than to add complexity

May be reconsidered for SHARD V2 if deterministic encryption is needed for audit log integrity.

### ChaCha20-Poly1305 (12-byte nonce)

**Status: Not planned**

The standard 12-byte nonce ChaCha20-Poly1305 (RFC 7539) is NOT being added because:
- XChaCha20-Poly1305 (24-byte nonce) covers the same use case with better nonce collision resistance
- Adding both would create two methods with overlapping purpose
- XChaCha20 is the IETF standard variant

### AES-256-CBC + HMAC-SHA256

**Status: Explicitly rejected**

CBC + HMAC is the legacy AEAD pattern. It is NOT being added because:
- AES-GCM is faster on modern CPUs (hardware acceleration)
- AES-GCM provides better side-channel properties (no CMA security issues like CBC+HMAC with certain HMAC constructions)
- GCM is the NIST-standard AEAD mode

### Deoxys-II

**Status: Not considered**

CAESAR finalist. Not added because:
- No Go implementation in stdlib or widely-used library
- AES-256-GCM and XChaCha20-Poly1305 provide equivalent security
- Complexity of adding a third AEAD without clear benefit

## Methods NOT Appropriate for SHARD

These are explicitly NOT being added and the reasoning is documented to avoid future scope creep:

| Algorithm | Reason for Rejection |
|-----------|----------------------|
| RC4 | Severely broken. Do not use. |
| DES/3DES | Key size too small. Do not use. |
| AES-CBC | No authentication. Do not use. |
| AES-CTR | No authentication. Do not use. |
| ECB mode | Cleartext pattern leakage. Never use. |
| Blowfish | 64-bit block size too small for modern use. |
| Twofish | No advantage over AES for SHARD's use case. |
| RC5 | Not widely implemented in Go. |

## External Dependencies Policy

New cryptographic primitives in `crypto/methods/` MUST be:
1. From the Go standard library, OR
2. From `golang.org/x/crypto`, OR
3. From a package that has undergone third-party security audit

No other external dependencies are acceptable for cryptographic code.
