# SHARD Protocol Agent Guide

This guide is for any coding agent working on the SHARD Protocol package.

## Overview

`packages/shard-protocol/` defines the SHARD protocol types and constants used by the Go SDK (`packages/shard-sdk-go/`). It was the first protocol implementation and has been superseded by the more complete `crypto/` library at the repository root.

**Note:** The `packages/shard-protocol/` implementation is simplified and does NOT use the full `crypto/methods/envelope/` format. It stores `nonce || ciphertext` as a single field. The authoritative implementation is now in `crypto/methods/envelope/`.

## Relationship to Other Packages

```
packages/shard-protocol/    ← Protocol types for Go SDK (simplified)
packages/shard-sdk-go/      ← Go SDK (uses shard-protocol)
                             
crypto/                    ← Authoritative crypto library
└── methods/envelope/     ← Authoritative envelope format
```

## Protocol File Structure

```
packages/shard-protocol/
├── protocol.go           ← Protocol types, constants, Encrypt/Decrypt functions
├── errors.go             ← Protocol error types
└── protocol_test.go      ← Tests
```

## Key Types

```go
type Envelope struct {
    Version     uint8     // Always 1
    Algorithm   AlgorithmID  // 0x0001=AES-GCM
    KeyVersion  uint32    // Caller-supplied
    Nonce      []byte    // Method-specific nonce
    Ciphertext []byte    // Encrypted data
}

type AlgorithmID uint16

const (
    AES256GCM AlgorithmID = 0x0001
)
```

## Algorithm IDs

| ID | Algorithm | Notes |
|----|-----------|-------|
| 0x0001 | AES-256-GCM | Primary algorithm |

## Important Notes

### Envelope Construction

The `packages/shard-protocol` version constructs envelopes like this:

```go
// In ParseEnvelope (simplified, NO magic bytes)
func ParseEnvelope(data []byte) (*Envelope, error) {
    // data = nonce(N) + ciphertext(M)
    // Does NOT have magic/version/algorithm header
    nonce := data[:algo.NonceSize()]
    ciphertext := data[algo.NonceSize():]
    return &Envelope{Nonce: nonce, Ciphertext: ciphertext}, nil
}
```

This is DIFFERENT from the `crypto/methods/envelope/` format which includes magic bytes and version.

### The SHARD-ENV-V1 Magic Bug

Early versions of the protocol used `"SHARD-ENV-V1"` (16 bytes) as a magic string. This was changed to `"SHARDENV"` (8 bytes magic).

Current format uses `"SHARDENV"` where:
- Bytes 0-7: `SHARDENV` (8 bytes magic)
- Byte 8: `1` (version byte)

**Important:** The magic is exactly 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

### Encryption Flow

```go
// In Encrypt
algo, _ := getAlgorithm(AES256GCM)
nonce := make([]byte, algo.NonceSize())
io.ReadFull(rand.Reader, nonce)
ciphertext, _ := algo.Encrypt(key, nonce, plaintext, aad)

// Envelope.Bytes() produces:
// nonce(N) + ciphertext(M) [NO header in shard-protocol version]
```

### Decryption Flow

```go
// In Decrypt
env, _ := ParseEnvelope(envelopeData)
// env.Nonce and env.Ciphertext are parsed from the blob
plaintext, _ := algo.Decrypt(key, env.Nonce, env.Ciphertext, nil)
```

## Registering Algorithms

```go
func RegisterAlgorithm(algo Algorithm) {
    registryLock.Lock()
    defer registryLock.Unlock()
    registry[algo.ID()] = algo
}
```

The `aesGCMAlgorithm` type implements the `Algorithm` interface and registers itself in `init()`.

## Deferred Work

This package is frozen. Changes should go to `crypto/` instead:

- Moving to full `crypto/methods/envelope/` format with magic bytes
- Adding XChaCha20 support — ✅ Implemented in `crypto/` (2026-03-20)
- Supporting multiple algorithm IDs

## Migration Path

When migrating from `packages/shard-protocol` to `crypto/methods/envelope/`:

1. The `crypto/` version includes magic bytes, version, and algorithm ID in the envelope
2. The `crypto/` version has correct nonce handling (no double-counting)
3. The `crypto/` version supports method registry
4. The Go SDK should update to use `crypto/methods/envelope/` directly

## Important Constants

```go
// In protocol.go
HeaderPrefixSize = 17  // Used for size validation
Magic = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}  // "SHARDENV"
V1FormatVersion = 1    // Version byte value

// The magic bytes written to envelope:
buf[0] = 0x53 // 'S'
buf[1] = 0x48 // 'H'
buf[2] = 0x41 // 'A'
buf[3] = 0x52 // 'R'
buf[4] = 0x44 // 'D'
buf[5] = 0x45 // 'E'
buf[6] = 0x4E // 'N'
buf[7] = 0x56 // 'V'
// Byte 8 = version = 1
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

## Testing

```bash
cd packages/shard-protocol
go test -v
```

## Relationship to Go SDK

The Go SDK (`packages/shard-sdk-go/`) imports `packages/shard-protocol/` and wraps it with:

- Higher-level client (`ShardSDK`)
- HTTP transport (`Client`)
- Resource clients (Organizations, Projects, Secrets, etc.)

The SDK's `protocol/` subdirectory is a thin wrapper around `shard-protocol` plus `crypto/` utilities.
