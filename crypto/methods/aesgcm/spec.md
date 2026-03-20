# AES-256-GCM Method Specification

## Algorithm ID

`0x0001`

## Overview

AES-256-GCM is the primary authenticated encryption method for SHARD. It provides both confidentiality (via AES block cipher in CTR mode) and authenticity (via GMAC tag). Hardware acceleration is used automatically when available (AES-NI on x86_64, ARM CE on ARM).

## Parameters

| Parameter       | Value  |
|-----------------|--------|
| Key size        | 32 B   |
| Nonce size      | 12 B   |
| Tag size        | 16 B   |
| Max plaintext   | ~64 GB |
| Mode            | CTR    |

## NIST Compliance

Implements NIST SP 800-38D. Nonce generation follows Section 8.2.1 (deterministic construction not used; random nonces via `crypto/rand`).

## Go Implementation

Uses `crypto/cipher.NewGCM` which:
- Constructs GCM from AES with hash length 128 bits
- Uses `crypto/rand` for nonce generation (caller-provided nonce path uses caller-supplied bytes)
- Computes GMAC over AAD || CIPHERTEXT || len(CIPHERTEXT) ⊕ nonce bottom

## AAD Requirements

AAD is authenticated but NOT included in the ciphertext. The caller is responsible for ensuring AAD uniqueness across distinct operations. Common SHARD pattern:

```
aad = "secret:{uuid}:v{version_number}"
```

AAD is typically the concatenation of resource identifier + version. It MUST NOT contain secret values.

## Test Vectors

See `crypto/test-vectors/aesgcm.json`.

## Security Considerations

- Key reuse: The same (key, nonce) pair MUST NOT be used for two different encryptions. With 12-byte random nonces, collision probability is negligible (~2^-93 for 2^32 operations).
- AAD integrity: AAD is authenticated but NOT encrypted. Do not place sensitive data in AAD.
- Tag verification: Decryption MUST NOT return plaintext until tag verification succeeds. Go's `gcm.Open` handles this.
