# AES-256-GCM

**Method ID:** `0x0001`

AES-256-GCM is the primary authenticated encryption method for SHARD. It provides both confidentiality (AES-CTR) and authenticity (GMAC). Hardware acceleration (AES-NI) is used automatically when available.

## When to Use

Use AES-256-GCM as the default choice for all new SHARD vault operations when running on x86_64 or ARM platforms with hardware support. It is faster than ChaCha20-Poly1305 on hardware with AES-NI.

**Prefer XChaCha20-Poly1305 when:**
- Running on platforms without AES-NI (older ARM, some embedded systems)
- A constant-time implementation is required regardless of hardware
- Software-only cryptography is policy-mandated

## Parameters

| Parameter | Value |
|-----------|-------|
| Key size | 32 bytes |
| Nonce size | 12 bytes |
| Tag size | 16 bytes |
| Max plaintext | ~64 GB |

## Usage

```go
import "github.com/shardhq/shard-mvp/crypto/methods/aesgcm"

// Encrypt
ciphertext, nonce, err := aesgcm.EncryptFromKey(key, plaintext, aad)

// Decrypt
plaintext, err := aesgcm.DecryptToKey(key, ciphertext, nonce, aad)
```

### Stateful encrypter (manages nonce internally)

```go
enc, err := aesgcm.NewEncrypter(key)
nonce := enc.Nonce()          // get the nonce that will be used
ct, err := enc.Encrypt(plaintext, aad)
```

### Stateful decrypter

```go
dec, err := aesgcm.NewDecrypter(key)
pt, err := dec.Decrypt(ciphertext, nonce, aad)
```

## AAD Construction

AAD is authenticated but NOT included in the ciphertext. Use a unique AAD per encryption operation.

SHARD pattern:
```
aad = "secret:{secret_id}:v{version_number}"
```

Example:
```
aad = "secret:abc123:v3"
```

## Reference vs. Production

**Production-ready.** This implementation uses Go's `crypto/cipher.NewGCM` which is a battle-tested, NIST-compliant GCM implementation backed by the Go standard library. Hardware acceleration via AES-NI is automatic on supported platforms.

The reference-level concern is the AES S-box lookup timing side-channel, which is fully mitigated by hardware AES-NI or by using XChaCha20-Poly1305 on platforms without it.

## Security Notes

- **Nonce reuse is catastrophic.** Never use the same (key, nonce) pair twice. With 12-byte random nonces, collision probability is negligible (~2^-93 for 2^32 operations).
- **AAD is authenticated, not encrypted.** Do not place secret data in AAD.
- **Tag verification is constant-time.** Go's `gcm.Open` returns no plaintext until tag verification succeeds.

## Test Vectors

See `crypto/test-vectors/aesgcm.json` for NIST SP 800-38D known-answer test vectors.

## Specification

Full specification: `crypto/methods/aesgcm/spec.md`
