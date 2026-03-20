# SHARD Cryptographic Methods — Specification

## Overview

The `crypto/methods/` directory contains concrete cryptographic method implementations.
Each subdirectory is a Go package implementing the interfaces defined in `crypto/crypto.go`.

## Method Interface

Every method MUST implement `crypto.Method`:

```go
type Method interface {
    Info() crypto.Info        // Static method metadata
    NewEncrypter(key []byte) (crypto.Encrypter, error)
    NewDecrypter(key []byte) (crypto.Decrypter, error)
}
```

Optionally, a method MAY implement:

```go
// For stateless, single-call encryption (preferred for SHARD use)
type EncrypterFromKey interface {
    EncryptFromKey(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error)
}
type DecrypterFromKey interface {
    DecryptToKey(key, ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

// For streaming encryption (when data size is unknown upfront)
type StreamEncrypter interface {
    EncryptStreaming(plaintext io.Reader, aad []byte) (io.Reader, error)
}

// For key wrapping (keys encrypted by another key)
type KeyWrapper interface {
    Wrap(kek, keyToWrap []byte) ([]byte, error)
    Unwrap(kek, wrapped []byte) ([]byte, error)
}
```

## Directory Structure

```
crypto/methods/
├── aesgcm/               # AES-256-GCM (ID: 0x0001)
│   ├── aead.go          # Method implementation
│   ├── aead_test.go     # Unit tests
│   └── spec.md           # This file
│
├── xchacha20poly1305/    # XChaCha20-Poly1305 (ID: 0x0002)
│   ├── aead.go
│   ├── aead_test.go
│   └── spec.md
│
├── keywrap/              # AES-KeyWrap (ID: 0x0003)
│   ├── keywrap.go
│   ├── keywrap_test.go
│   └── spec.md
│
├── envelope/             # Binary envelope format (SHARD V1)
│   ├── envelope.go
│   ├── envelope_test.go
│   └── spec.md
│
└── registry/             # Global method registry
    ├── registry.go
    └── spec.md
```

## Registered Method IDs

| ID       | Name                  | Key Size | Nonce Size | Reference                          |
|----------|-----------------------|----------|------------|------------------------------------|
| 0x0001   | AES-256-GCM           | 32 B     | 12 B       | NIST SP 800-38D                    |
| 0x0002   | XChaCha20-Poly1305    | 32 B     | 24 B       | RFC 8439                           |
| 0x0003   | AES-256-KeyWrap       | 32 B     | N/A        | NIST SP 800-38F                    |
| 0x0001XX | Reserved (SHARD use)   | —        | —          |                                    |
| 0xE000–0xEFFF | Private use      | —        | —          | For internal/organization use      |
| 0xF000–0xFFFF | Experimental    | —        | —          | Not for production use             |

## Adding a New Method

1. Create `crypto/methods/<name>/` subdirectory
2. Implement `crypto.Method` interface in `<name>.go`
3. Implement `crypto.EncrypterFromKey` and `crypto.DecrypterFromKey`
4. Assign a unique ID from the appropriate range above
5. Add a `Register()` function that calls `registry.Register(id, method{})`
6. Add spec to `<name>/spec.md`
7. Add test vectors to `crypto/test-vectors/<name>.json`
8. Call `Register()` from `crypto/methods/all/all.go`

## Design Rules

1. **No dependency cycles.** A method package MUST NOT import any other method package.
2. **No external crypto dependencies** (except `crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/chacha20poly1305` from stdlib, and `golang.org/x/crypto`).
3. **Stateless where possible.** Prefer `EncryptFromKey` over maintaining an `Encrypter` struct with internal nonce state.
4. **Constant-time operations** for key comparison and tag comparison.
5. **Explicit over Magic.** Prefer constructor functions over global registration for internal use.
