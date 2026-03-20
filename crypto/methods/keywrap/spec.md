# AES-256-KeyWrap Method Specification

## Algorithm ID

`0x0003`

## Overview

AES-KeyWrap (KW) from NIST SP 800-38F is a deterministic key wrapping mechanism. Unlike AES-GCM which encrypts arbitrary data, KeyWrap is specifically designed to protect cryptographic keys. It outputs ciphertext that is always a multiple of 8 bytes, and includes built-in integrity via the initial ciphertext vector (ICV).

KeyWrap is NOT an authenticated encryption mode for general data. It should only be used for wrapping keys.

## Parameters

| Parameter       | Value      |
|-----------------|------------|
| Key size (KEK)  | 32 B       |
| Key size (key)  | Any ≥16, multiple of 8 |
| Output size     | Input size + 8 B |
| Mode            | NIST SP 800-38F (simplified) |

## NIST Compliance

Implements the Simplified AES Key Wrap Algorithm from NIST SP 800-38F, Appendix A. This variant uses AES as the underlying block cipher with a fixed initial value.

## Go Implementation

Uses `crypto/aes` with a custom KeyWrap construction following the NIST profile. Does not use the stdlib `crypto/cipher` KW mode since Go doesn't provide one.

## Go Interfaces

The method implements `crypto.Method` via `NewEncrypter`/`NewDecrypter` and `crypto.KeyWrapper` via `Wrap`/`Unwrap`:

```go
// Standalone functions — preferred for stateless use
wrapped := keywrap.Wrap(kek, keyToWrap)
key, err := keywrap.Unwrap(kek, wrapped)

// Via crypto.KeyWrapper interface
var kw crypto.KeyWrapper = method{}
wrapped, err := kw.Wrap(kek, keyToWrap)
key, err := kw.Unwrap(kek, wrapped)

// Stateful encrypter/decrypter (stores KEK)
enc, _ := keywrap.NewEncrypter(kek)
ciphertext := enc.Encrypt(plaintext, nil) // nil AAD
```

## Use in SHARD

KeyWrap is used for encrypting data encryption keys (DEKs) with key encryption keys (KEKs). The KEK is derived from the master secret via HKDF. Each DEK is wrapped before storage, unwrapped before use.

```
DEK (32 bytes) → KeyWrap(KEK, DEK) → Wrapped DEK (40 bytes)
```

## Security Considerations

- KeyWrap is deterministic: same (KEK, key) always produces same output. This is intentional for key management.
- KEK reuse: The same KEK may wrap many different keys. This is the intended use.
- AAD is NOT used in KeyWrap (and not supported by this implementation).
