# AES-256-KeyWrap

**Method ID:** `0x0003`

AES-KeyWrap (KW) from NIST SP 800-38F is a deterministic key wrapping mechanism designed specifically for protecting cryptographic keys. It is NOT an authenticated encryption mode for general data.

## When to Use

Use KeyWrap for wrapping data encryption keys (DEKs) with key encryption keys (KEKs). This is the SHARD key hierarchy pattern:

```
Master Secret → HKDF → KEK
DEK → KeyWrap(KEK, DEK) → Wrapped DEK (stored)
Wrapped DEK → KeyUnwrap(KEK, wrapped) → DEK (in memory)
```

**Do NOT use KeyWrap for general-purpose encryption.** For encrypting secret values, use AES-256-GCM or XChaCha20-Poly1305.

## Parameters

| Parameter | Value |
|-----------|-------|
| KEK size | 32 bytes |
| Key to wrap | Any ≥16 bytes, multiple of 8 |
| Output overhead | +8 bytes (ICV) |
| Deterministic | Yes (by design) |

## Usage

```go
import "github.com/shardhq/shard-mvp/crypto/methods/keywrap"

// Wrap a key
wrapped, err := keywrap.Wrap(kek, keyToWrap)

// Unwrap a key
unwrapped, err := keywrap.Unwrap(kek, wrapped)
```

## Reference vs. Production

**Production-ready.** This implementation follows the NIST SP 800-38F Simplified AES Key Wrap Algorithm (Appendix A) using Go's `crypto/aes`. No timing side-channels in the AES S-box (hardware-accelerated path).

KeyWrap is deterministic by design — this is a feature for key management, not a bug. The same KEK wrapping the same key always produces the same output, enabling key rotation and auditability.

## Security Notes

- **Deterministic output** is intentional and required for key management use cases.
- **AAD is not supported** in KeyWrap and is not needed — the key being wrapped serves as its own integrity check.
- **KEK reuse is expected** — the same KEK wraps many different DEKs in normal operation.

## Test Vectors

See `crypto/test-vectors/keywrap.json` for NIST SP 800-38F test vectors.

## Specification

Full specification: `crypto/methods/keywrap/spec.md`
