# SHARD Crypto — Root Specification

## Purpose

`crypto/` is the authoritative cryptographic library for SHARD. It provides:

1. **Core interfaces** for all cryptographic operations (encryption, decryption, key wrapping, streaming)
2. **Concrete method implementations** (AES-256-GCM, XChaCha20-Poly1305, AES-KeyWrap)
3. **A versioned binary envelope format** for serializing encrypted data
4. **A global method registry** for algorithm discovery at runtime

`crypto/` is completely standalone. It has no external dependencies beyond the Go standard library and MUST NOT import any application code (no `shard-mvp/backend`, no `shard-mvp/packages`).

## Core Interfaces (`crypto/crypto.go`)

```go
// Identifies a method. All method IDs are uint16.
type ID uint16

// Static metadata about a method (name, key/nonce/tag sizes, reference)
type Info struct {
    ID         ID
    Name       string
    NonceSize  NonceSize
    TagSize    TagSize
    KeySize    KeySize
    Reference  string
}

// Stateful encrypter — generates a fresh nonce on each NewEncrypter call
type Encrypter interface {
    Encrypt(plaintext, aad []byte) (ciphertext []byte, err error)
    Nonce() []byte
}

// Stateful decrypter
type Decrypter interface {
    Decrypt(ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

// Full method: metadata + constructors for both directions
type Method interface {
    Info() Info
    NewEncrypter(key []byte) (Encrypter, error)
    NewDecrypter(key []byte) (Decrypter, error)
}

// Stateless single-call encryption — preferred for SHARD
type EncrypterFromKey interface {
    EncryptFromKey(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error)
}

// Stateless single-call decryption
type DecrypterFromKey interface {
    DecryptToKey(key, ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

// Key wrapping (for encrypting keys with another key)
type KeyWrapper interface {
    Wrap(kek, keyToWrap []byte) (wrapped []byte, err error)
    Unwrap(kek, wrapped []byte) (key []byte, err error)
    KeySize() KeySize
    WrappedKeySize() int
}
```

## Method Packages

Each method lives in `crypto/methods/<name>/` and implements `crypto.Method`.
The preferred pattern is also implementing `crypto.EncrypterFromKey` and `crypto.DecrypterFromKey`
for stateless, single-call use without needing to construct an Encrypter/Decrypter struct.

## Envelope Format (`crypto/methods/envelope/`)

The envelope is a versioned binary format for serializing encrypted data. See `envelope-v1.md` for the authoritative binary format specification.

```
Bytes 0-7:   Magic number (BE int64) = 0x5348415244454E56 ("SHARDENV")
Byte  8:     Version (always 1 for now)
Bytes 9-10: Algorithm ID (uint16, big-endian)
Bytes 11-14: Key version (uint32, big-endian)
Bytes 15-16: Nonce length (uint16, big-endian)
Bytes 17+:   Nonce (variable length per algorithm)
              Ciphertext + auth tag (remaining bytes)
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

**Header prefix:** 17 bytes (fixed)
**Minimum envelope:** 17 + 16 = 33 bytes (header prefix + minimum ciphertext with auth tag)

The envelope layer handles:
- Binary serialization of all header fields
- Nonce generation (delegates to the method)
- Assembling the serialized envelope bytes

The envelope does NOT know how to encrypt or decrypt — it delegates to registered methods.

## Registry (`crypto/methods/registry/`)

Two registries exist:

1. **Global registry** (`registry.Register`, `registry.Get`) — package-level singleton for runtime algorithm discovery
2. **Local registry** (`registry.New()`) — per-instance registry for isolated use

The global registry is initialized lazily. When first accessed, it auto-registers all built-in methods (AES-GCM).

```go
// At startup (implicit, lazy initialization):
ciphertext, nonce, err := aesgcm.EncryptFromKey(key, plaintext, aad)

// Explicit registration (for adding custom methods):
registry.Register(0x0001, aesgcm.Method{})

// Runtime lookup:
v, ok := registry.Get(0x0001)
method := v.(crypto.EncrypterFromKey)
```

## Versioned Protocol Evolution

The envelope format's version byte (byte 16) allows the format to evolve:

| Version | Status   | Notes                                    |
|---------|----------|------------------------------------------|
| 0       | Reserved | Never used                               |
| 1       | Current  | AES-256-GCM, XChaCha20-Poly1305          |
| 2+      | Future   | Would require a major protocol version   |

When adding a new format version:
1. Update `envelope.CurrentVersion`
2. Implement version-specific `EncryptV2`, `DecryptV2` or create `envelopev2/` package
3. Update `envelope.Parse` to route by version
4. Add test vectors to `crypto/test-vectors/`

## Key Versioning

Key versions are opaque `int32` values stored in the envelope header. The crypto library does NOT manage key storage or rotation — that is an application concern.

Applications using SHARD should map key version integers to actual key material:

```
keyVersion=1 → derive key from master key using HKDF-SHA256("shard-kdf", version=1)
keyVersion=2 → derive key from master key using HKDF-SHA256("shard-kdf", version=2)
```

## AAD (Authenticated Additional Data)

AAD is passed to both `Encrypt` and `Decrypt`. The SHARD convention is:

```
aad = "secret:{secretID}:v{version}"   // for secret encryption
aad = "token:{tokenID}"                // for token encryption
aad = ""                               // for key wrapping
```

The caller is responsible for choosing and validating AAD. Encryption methods treat AAD as opaque bytes.

## Security Notes

- All nonce generation uses `crypto/rand` (cryptographically secure)
- AES-256-GCM uses `crypto/cipher.NewGCM` (hardware-accelerated when available)
- XChaCha20-Poly1305 uses `crypto/chacha20poly1305` (Go's stdlib implementation)
- AES-KeyWrap follows NIST SP 800-38F (simplified NIST profile)
- All method implementations use Go's constant-time primitives internally
- Plaintext is never held in memory longer than necessary
