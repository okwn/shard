# SHARD Protocol

**A versioned, algorithm-agnostic authenticated encryption envelope for the SHARD platform.**

SHARD Protocol defines a self-describing binary envelope format for authenticated encrypted data. It is transport-agnostic, storage-agnostic, and algorithm-agnostic. Implementations in Go, TypeScript, and other languages produce and consume identical envelopes.

## Core Properties

| Property | Value |
|----------|-------|
| Current version | V1 |
| Magic | `SHARDENV` (8 bytes ASCII: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56) |
| Fixed header prefix | 17 bytes |
| Minimum envelope | 37 bytes |
| Default algorithm | AES-256-GCM (ID: `0x0001`) |
| Key version | Opaque `uint32`, application-managed |
| AAD | Caller-supplied, not stored in envelope |

**Note:** The version byte (1) is at offset 8, NOT part of the magic. The magic identifies the format; the version identifies the format version.

## Quick Start

```go
import (
    "crypto/rand"
    shardprotocol "github.com/shardhq/shard-mvp/packages/shard-protocol"
)

key := make([]byte, 32)
rand.Read(key)

// Encrypt — key version is application-managed
envelope, err := shardprotocol.Encrypt(1, key, []byte("secret-value"), []byte("secret:abc:v1"))
if err != nil {
    log.Fatal(err)
}

// Decrypt
plaintext, keyVersion, err := shardprotocol.Decrypt(key, envelope)
if err != nil {
    log.Fatal(err)
}
fmt.Println(string(plaintext), keyVersion)
```

## Envelope Format

```
Bytes 0–7:    Magic: "SHARDENV" (8 bytes: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56)
Byte  8:       Version: 1
Bytes 9–10:    Algorithm ID (big-endian uint16)
Bytes 11–14:   Key Version (big-endian uint32)
Bytes 15–16:   Nonce Length (big-endian uint16)
Bytes 17+:     Nonce (variable) + Ciphertext (variable)
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

The fixed 17-byte prefix means parsers can extract version, algorithm, and key version without scanning. Nonce length determines where ciphertext begins.

Full specification: [`spec/V1.md`](spec/V1.md)

## Algorithm Registry

| ID       | Algorithm             | Nonce | Notes                        |
|----------|-----------------------|-------|------------------------------|
| 0x0001   | AES-256-GCM           | 12 B  | Default; required            |
| 0x0002   | XChaCha20-Poly1305    | 24 B  | Quantum-resistant            |
| 0x0003   | AES-256-KeyWrap       | —     | For key wrapping, not secrets|

Methods are registered in `crypto/` and imported implicitly. See [`crypto/spec/method-ids.md`](../crypto/spec/method-ids.md) for the full registry and ID assignment policy.

## Relationship to `crypto/`

```
packages/shard-protocol/   ← SHARD Protocol (SDK layer)
        │
        └── imports
                │
                ▼
crypto/methods/envelope/    ← V1 envelope binary format
crypto/methods/aesgcm/     ← AES-256-GCM implementation
crypto/methods/registry/   ← Method registry
```

`packages/shard-protocol/` is a thin SDK layer over `crypto/`. Its responsibilities:
- Clean `Encrypt`/`Decrypt` API for callers
- Type definitions (`Envelope`, `AlgorithmID`, error types)
- SHARD-specific conventions (AAD format, method defaults)
- Language SDK integration

The `crypto/` library is the authoritative source for the binary format and algorithm implementations.

## Standalone Use

The protocol package has **no external dependencies** (only Go standard library + `crypto/`). It does not require PostgreSQL, Redis, or any SHARD Vault component.

```go
import shardprotocol "github.com/shardhq/shard-mvp/packages/shard-protocol"
```

## Security Properties

- **Authenticated encryption** — All registered methods provide AEAD. Modified ciphertext causes decryption failure.
- **Nonce uniqueness** — Nonces generated via `crypto/rand`. Never reuse a (key, nonce) pair.
- **Key versioning** — `KeyVersion` enables rotation without re-encrypting all secrets.
- **No AAD in envelope** — AAD must be known at decrypt time; protects against context binding errors.
- **Key derivation not performed** — Application is responsible for mapping `KeyVersion` to key material.

## Extensibility

**New algorithm**: Add to `crypto/methods/<name>/` and register. The V1 envelope format requires no changes.

**New protocol version**: A V2 format would use a different magic number (`SHARDENV2`). V1 and V2 coexist in the same binary. Dispatch is by magic.

See [`crypto/spec/compatibility.md`](../crypto/spec/compatibility.md) for full compatibility and versioning details.

## Related Specifications

| Document | Content |
|----------|---------|
| `crypto/spec/envelope-v1.md` | Full envelope binary format specification |
| `crypto/spec/method-ids.md` | Algorithm ID registry and assignment policy |
| `crypto/spec/key-model.md` | Key versioning and derivation model |
| `crypto/spec/compatibility.md` | Forward/backward compatibility, migration |
