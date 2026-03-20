# SHARD Crypto Library Agent Guide

This guide is for any coding agent developing cryptographic functionality in SHARD.

## Overview

The `crypto/` directory is the **authoritative cryptographic library** for SHARD. All SDKs and the MVP backend must use this library for encryption — do not implement ad-hoc crypto logic.

## Directory Structure

```
crypto/
├── AGENT_GUIDE.md           ← This file
├── crypto.go                ← Core interfaces and type definitions
├── go.mod
│
├── methods/                 ← Algorithm implementations
│   ├── aesgcm/              ← AES-256-GCM (primary)
│   │   ├── aead.go
│   │   └── aead_test.go
│   ├── xchacha20poly1305/  ← XChaCha20-Poly1305
│   │   ├── aead.go
│   │   └── aead_test.go
│   ├── keywrap/            ← AES-256-KeyWrap
│   │   ├── keywrap.go
│   │   └── keywrap_test.go
│   ├── envelope/           ← SHARD envelope format
│   │   ├── envelope.go
│   │   └── envelope_test.go
│   ├── registry/           ← Method registry
│   │   └── registry.go
│   └── all/                ← Registers all methods
│       └── all.go
│
├── spec/                   ← Protocol specifications
│   ├── spec.md             ← Core spec
│   ├── envelope-v1.md      ← Envelope format spec
│   ├── key-model.md        ← Key hierarchy design
│   ├── envelope-encryption.md
│   ├── compatibility.md
│   └── method-ids.md
│
└── test-vectors/           ← Test vectors for verification
    ├── aesgcm/
    ├── xchacha20poly1305/
    ├── keywrap/
    ├── envelope/
    └── compatibility/
```

## Core Interfaces (`crypto.go`)

All methods must implement these interfaces:

```go
type Method interface {
    Info() Info  // Returns method metadata (ID, name, nonce size, etc.)
    NewEncrypter(key []byte) (Encrypter, error)
    NewDecrypter(key []byte) (Decrypter, error)
    NewSealerUnsealer(key []byte) (SealerUnsealer, error)
}

type Info struct {
    ID        ID        // uint16 method ID
    Name      string    // "AES-256-GCM"
    Noncesize NonceSize // 12 for GCM
    Tagsize   TagSize   // 16 for GCM
    Keysize   KeySize   // 32 for AES-256
    Reference string    // NIST link or similar
}
```

**Method IDs:**
- `0x0001` = AES-256-GCM
- `0x0002` = XChaCha20-Poly1305
- `0x0003` = AES-256-KeyWrap

## Required Method Functions

Each method must provide these four ways to use it:

```go
// 1. Encrypter (generates own nonce)
type Encrypter interface {
    Encrypt(plaintext, aad []byte) (ciphertext []byte, err error)
    Nonce() []byte
}

// 2. Decrypter (nonce passed in)
type Decrypter interface {
    Decrypt(ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

// 3. SealerUnsealer (nonce generated internally, returned in output)
type SealerUnsealer interface {
    Seal(plaintext, aad []byte) (ciphertext []byte, err error)
    Unseal(ciphertext, aad []byte) (plaintext []byte, err error)
}

// 4. FromKey functions (convenience)
EncryptFromKey(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error)
DecryptToKey(key, ciphertext, nonce, aad []byte) (plaintext []byte, err error)
```

## Adding a New Method

### 1. Create the method directory

```bash
mkdir -p crypto/methods/newmethod
```

### 2. Implement the method

```go
// crypto/methods/newmethod/aead.go
package newmethod

import (
    "github.com/shardhq/shard-mvp/crypto"
)

const (
    IDVal        = 0x0004  // Next available ID
    Name         = "CHACHA20-POLY1305"
    NonceSizeVal = 12
    TagSizeVal   = 16
    KeySizeVal   = 32
)

type method struct{}

func (m method) Info() crypto.Info {
    return crypto.Info{
        ID:        IDVal,
        Name:      Name,
        Noncesize: NonceSizeVal,
        Tagsize:   TagSizeVal,
        Keysize:   KeySizeVal,
    }
}

func (m method) NewEncrypter(key []byte) (crypto.Encrypter, error) {
    return NewEncrypter(key)
}

func (m method) NewDecrypter(key []byte) (crypto.Decrypter, error) {
    return NewDecrypter(key)
}

func (m method) NewSealerUnsealer(key []byte) (crypto.SealerUnsealer, error) {
    return NewSealerUnsealer(key)
}

func Register() {
    registry.MustRegister(uint16(IDVal), method{})
}
```

### 3. Register in `methods/all/all.go`

```go
package all

import (
    "github.com/shardhq/shard-mvp/crypto/methods/newmethod"
)

func init() {
    aesgcm.Register()
    xchacha20poly1305.Register()
    keywrap.Register()
    envelope.Register()
    newmethod.Register()  // Add this
}
```

### 4. Add test vectors

Create `crypto/test-vectors/newmethod/vectors.json`:

```json
{
  "algorithm": "CHACHA20-POLY1305",
  "vectors": [
    {
      "name": "basic encryption",
      "key": "0102030405060708091011121314151617181920212223242526272829303132",
      "nonce": "010203040506070809101112",
      "plaintext": "74686973206973206d657373616765",
      "aad": "737065633a7365637265743a7631",
      "ciphertext": "..."
    }
  ]
}
```

### 5. Implement FromKey functions

```go
func EncryptFromKey(key, plaintext, aad []byte) ([]byte, []byte, error) {
    // Generate nonce, encrypt, return ciphertext and nonce
}

func DecryptToKey(key, ciphertext, nonce, aad []byte) ([]byte, error) {
    // Decrypt and return plaintext
}
```

## Envelope Format

The SHARD envelope is defined in `methods/envelope/envelope.go`. It is a self-describing binary format used for wire transmission.

### Format

```
Offset  Size  Field          Type      Description
-----  ----  -----          ----      -----------
  0      8   Magic         [8]byte   "SHARDENV" (0x5348415244454E56)
  8      1   Version        uint8     Always 1
  9      2   Algorithm ID  uint16     0x0001=AES-GCM, etc.
 11      4   Key Version   uint32     Caller-supplied
 15      2   Nonce Length  uint16     Nonce size in bytes
 17      N   Nonce         [N]byte    Method-specific nonce
17+N     M   Ciphertext    [M]byte    AEAD output
```

### Critical Envelope Bug (FIXED)

The `Encrypt` function was storing `nonce || ciphertext` but `Decrypt` was passing both separately, double-counting the nonce. **This was fixed:**

- `Encrypt` now stores `Ciphertext = encrypted || tag` (no nonce prefix)
- `Decrypt` passes `ciphertext` (no nonce) and `nonce` separately
- `SealerUnsealer.Seal` returns `nonce || ciphertext`, so `Encrypt` must strip the nonce before storing

### Envelope Header

```go
const (
    HeaderPrefixSize = 17  // magic(8) + version(1) + algoID(2) + keyVersion(4) + nonceLen(2)
    MinNonceLen = 12
    MaxNonceLen = 32
)
```

## Method-Specific Notes

### AES-256-GCM (`aesgcm/`)

- Uses Go stdlib `crypto/cipher` and `crypto/aes`
- Nonce: 12 bytes (Go's GCM standard)
- Tag: 16 bytes (appended by `Seal`, expected by `Open`)

### XChaCha20-Poly1305 (`xchacha20poly1305/`)

- Uses `golang.org/x/crypto` (NOT stdlib)
- Nonce: 24 bytes (XChaCha20 standard)
- Tag: 16 bytes

### AES-256-KeyWrap (`keywrap/`)

- Deterministic (no nonce needed)
- Output: wrapped key + 8-byte integrity tag
- Nonce length in header = 0
- Used for key encryption (KEK/DEK model)

## Test Vector Format

Each method directory should have a `vectors.json` file:

```json
{
  "algorithm": "AES-256-GCM",
  "testVectors": [
    {
      "key": "<hex, 32 bytes>",
      "nonce": "<hex, 12 bytes>",
      "plaintext": "<hex>",
      "aad": "<hex or omit>",
      "ciphertext": "<hex, includes 16-byte tag>",
      "note": "optional"
    }
  ],
  "katVectors": [
    {
      "name": "NIST KAT",
      "key": "<hex>",
      "plaintext": "<hex>",
      "ciphertext": "<hex>"
    }
  ]
}
```

## Cross-Language Compatibility

When implementing crypto for SHARD:

1. **Always use the shared interfaces** — don't add method-specific logic outside `methods/`
2. **Use standard parameters** — 32-byte keys, 12-byte nonces for GCM, 24-byte for XChaCha20
3. **Append auth tag** — AEAD output is `ciphertext || tag`
4. **Big-endian encoding** — All multi-byte fields in envelope header use big-endian
5. **Document NIST references** — Link to relevant spec in `Info().Reference`

## Important Constants

```go
// crypto/crypto.go
KeySize256 = 32

// crypto/methods/aesgcm/aead.go
IDVal        = 0x0001
Name         = "AES-256-GCM"
NonceSizeVal = 12
TagSizeVal   = 16
KeySizeVal   = 32

// crypto/methods/envelope/envelope.go
HeaderPrefixSize = 17
Magic = 0x53484152_4445_4E56_5631n  // Lower 8 bytes: "SHARDENV"
```

## Deferred Work

- Additional cipher support (Blake3, SM4-GCM)
- Post-quantum algorithm support (CRYSTALS-Kyber)
- Multi-recipient encryption envelope variant
- Detached metadata signatures
- Streaming encryption with chunk-level integrity

See `KNOWN_GAPS.md` in the repository root for full details.
