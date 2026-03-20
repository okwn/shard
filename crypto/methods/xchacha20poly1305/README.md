# XChaCha20-Poly1305

**Method ID:** `0x0002`

XChaCha20-Poly1305 is an authenticated encryption method providing equivalent 256-bit security without hardware AES support. It uses the IETF XChaCha20-Poly1305 construction with a 24-byte nonce.

## When to Use

Use XChaCha20-Poly1305 when:
- Running on platforms without AES-NI (older ARM, some embedded systems, browsers via WASM)
- A constant-time, software-only implementation is required
- Portability across platforms with varying hardware support is needed

**Prefer AES-256-GCM when:**
- Running on x86_64 or ARM platforms with AES-NI (most cloud servers, modern desktops)
- Maximum performance is required on hardware-accelerated platforms

## Parameters

| Parameter | Value |
|-----------|-------|
| Key size | 32 bytes |
| Nonce size | 24 bytes (XNonce) |
| Tag size | 16 bytes |
| Max plaintext | ~256 GB |

## Usage

```go
import "github.com/shardhq/shard-mvp/crypto/methods/xchacha20poly1305"

// Encrypt
ciphertext, nonce, err := xchacha20poly1305.EncryptFromKey(key, plaintext, aad)

// Decrypt
plaintext, err := xchacha20poly1305.DecryptToKey(key, ciphertext, nonce, aad)
```

### Stateful encrypter

```go
enc, err := xchacha20poly1305.NewEncrypter(key)
nonce := enc.Nonce()
ct, err := enc.Encrypt(plaintext, aad)
```

### Stateful decrypter

```go
dec, err := xchacha20poly1305.NewDecrypter(key)
pt, err := dec.Decrypt(ciphertext, nonce, aad)
```

## AAD Construction

Same as AES-256-GCM: AAD is authenticated but not encrypted. Use a unique AAD per encryption operation.

SHARD pattern:
```
aad = "secret:{secret_id}:v{version_number}"
```

## Reference vs. Production

**Production-ready.** This implementation uses `golang.org/x/crypto/chacha20poly1305`, which is a pure-Go constant-time implementation. No timing side-channels exist regardless of hardware.

On platforms with AES-NI, XChaCha20-Poly1305 is slower than AES-256-GCM. On platforms without AES-NI, XChaCha20-Poly1305 is faster than software AES.

## Security Notes

- **Nonce reuse is catastrophic.** Never use the same (key, nonce) pair twice. The 24-byte nonce provides better collision resistance than 12-byte nonces.
- **AAD is authenticated, not encrypted.** Do not place secret data in AAD.
- **Constant-time operation.** The pure-Go implementation has no data-dependent timing side-channels.

## Test Vectors

See `crypto/test-vectors/xchacha20poly1305.json` for RFC 8439 test vectors.

## Specification

Full specification: `crypto/methods/xchacha20poly1305/spec.md`
