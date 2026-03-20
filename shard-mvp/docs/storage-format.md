# SHARD MVP Storage Format vs Canonical Envelope

This document explains the relationship between the MVP's database storage format and the canonical SHARD envelope format used in the protocol.

## Overview

| Aspect | MVP Storage Format | Canonical Envelope Format |
|--------|-------------------|-------------------------|
| **Location** | Database (`secret_versions` table) | Wire transmission, client SDKs |
| **Self-describing** | No (relies on schema) | Yes (magic bytes, algorithm ID) |
| **Nonce storage** | Separate `nonce` column | Embedded in blob |
| **Algorithm ID** | Implicit (AES-256-GCM only) | Explicit in header (0x0001) |
| **Key version** | Separate `key_version` column | Embedded in header |
| **Overhead** | None (pure ciphertext) | +17 bytes (header) |

## Why Two Formats?

**MVP Storage** prioritizes simplicity and efficiency:
- Single-master-key model doesn't need algorithm negotiation
- Separate columns allow indexed queries (e.g., find all secrets with key_version=1)
- Less storage overhead per secret

**Canonical Envelope** prioritizes interoperability:
- Self-describing format works with any algorithm
- Contains all information needed to decrypt without external context
- Suitable for wire protocol, client SDKs, key escrow, backup/restore

## Format Specifications

### MVP Storage Format

```
secret_versions table:
├── ciphertext  BYTEA  ── nonce || ciphertext_with_tag  (variable length)
├── nonce       BYTEA  ── 12 bytes (redundant with ciphertext prefix)
└── key_version INT    ── always 1 in MVP
```

Where:
- `ciphertext_with_tag` = encrypted plaintext || 16-byte GCM authentication tag
- Total ciphertext length = 12 (nonce) + plaintext_length + 16 (tag)

### Canonical Envelope Format

```
Offset   Size  Field
------   ----  -----
0        8     Magic "SHARDENV" (0x5348415244454E56)
8        1     Version (1)
9        2     Algorithm ID (0x0001 = AES-256-GCM)
11       4     Key Version (big-endian uint32)
15       2     Nonce Length = 12 (big-endian uint16)
17       N     Nonce (12 bytes for AES-256-GCM)
17+N     M     Ciphertext with tag (variable)
```

Minimum envelope size = 17 (header) + 12 (nonce) + 16 (tag) = **45 bytes**

## Conversion Functions

The `envelope_bridge.go` file provides lossless conversion:

### Storage → Envelope

```go
// Convert MVP storage to canonical envelope
envelopeBytes, err := StorageToEnvelope(ciphertext, nonce, keyVersion)
```

**Process:**
1. Extract nonce from first 12 bytes of ciphertext
2. Extract ciphertext_with_tag from remaining bytes
3. Build 17-byte header with magic, version, algorithm ID, key version, nonce length
4. Concatenate: header || nonce || ciphertext_with_tag

### Envelope → Storage

```go
// Convert canonical envelope to MVP storage
ciphertext, nonce, keyVersion, err := EnvelopeToStorage(envelopeBytes)
```

**Process:**
1. Validate magic bytes and version
2. Extract algorithm ID (verify it's AES-256-GCM)
3. Extract key version from header
4. Extract nonce length and nonce value
5. Extract ciphertext_with_tag
6. Merge: nonce || ciphertext_with_tag for ciphertext

## Migration Path

The formats are designed to coexist. The MVP can:

1. **Continue using storage format** internally (no changes needed)
2. **Convert to envelope** when transmitting to clients
3. **Accept envelope format** for secret import/backup restore
4. **Migrate storage to envelope** later by:
   - Running a one-time migration that converts `ciphertext || nonce` columns to a single `envelope` column
   - Update application code to use `envelope.Parse()` instead of separate column access

## Example Conversion

Given:
- Plaintext: `"my-secret"`
- Secret ID: `sec_abc123`
- Version: `1`
- AAD: `"secret:sec_abc123:v1"`

**MVP Encryption:**
```go
ciphertext, nonce, _ := svc.Encrypt([]byte("my-secret"), []byte("secret:sec_abc123:v1"))
// ciphertext = nonce(12) || ciphertext_with_tag
// nonce = [random 12 bytes]
```

**Storage Record:**
| Column | Value |
|--------|-------|
| ciphertext | `0x8f5c...<28 bytes total>` |
| nonce | `0x8f5c...<12 bytes>` |
| key_version | `1` |

**Envelope (Storage → Envelope):**
```go
env, _ := StorageToEnvelope(ciphertext, nonce, 1)
// env = magic(8) || ver(1) || alg_id(2) || kv(4) || nl(2) || nonce(12) || ct_with_tag(28)
```

## Testing

See `internal/crypto/envelope_bridge_test.go` for comprehensive tests:

- `TestStorageToEnvelopeRoundTrip` - Verifies storage → envelope → storage is lossless
- `TestEnvelopeToStorageRoundTrip` - Verifies envelope → storage → envelope is lossless
- `TestCrossFormatDecryption` - Verifies encryption in one format decrypts in other
- `TestValidateEnvelopeRejectsMalformed` - Verifies validation catches bad input

## Security Considerations

Both formats use identical AES-256-GCM encryption:
- Same key derivation from master key
- Same AAD construction
- Same nonce generation (12 bytes, cryptographically random)
- Same authentication tag (16 bytes)

The only difference is how ciphertext, nonce, and key version are framed. This means:
- **No security degradation** from using storage format
- **Format conversion is safe** — no cryptographic operations involved
- **Either format can decrypt** secrets encrypted in the other

## API Reference

### StorageToEnvelope

```go
func StorageToEnvelope(ciphertext, nonce []byte, keyVersion int32) ([]byte, error)
```

Converts MVP storage format to canonical envelope.

**Parameters:**
- `ciphertext`: Storage ciphertext (nonce || ciphertext_with_tag)
- `nonce`: 12-byte nonce (can be nil, will be extracted from ciphertext)
- `keyVersion`: Key version to embed in envelope header

**Returns:**
- Canonical envelope bytes: header(17) || nonce(12) || ciphertext_with_tag

### EnvelopeToStorage

```go
func EnvelopeToStorage(envelopeBytes []byte) (ciphertext, nonce []byte, keyVersion int32, err error)
```

Converts canonical envelope to MVP storage format.

**Parameters:**
- `envelopeBytes`: Canonical envelope bytes

**Returns:**
- `ciphertext`: Storage format (nonce || ciphertext_with_tag)
- `nonce`: Extracted 12-byte nonce
- `keyVersion`: Extracted from envelope header
- `err`: Error if envelope is malformed

### StorageToEnvelopeWithAAD

```go
func StorageToEnvelopeWithAAD(ciphertext, nonce []byte, keyVersion int32, secretID string, version int32) ([]byte, []byte, error)
```

Convenience function that also returns the AAD used for encryption.

### EnvelopeToStorageWithAAD

```go
func EnvelopeToStorageWithAAD(envelopeBytes []byte, secretID string, version int32) ([]byte, []byte, int32, []byte, error)
```

Convenience function that reconstructs AAD for decryption.

### ValidateEnvelope

```go
func ValidateEnvelope(envelopeBytes []byte) error
```

Non-destructively validates envelope structure.

### ParseEnvelopeInfo

```go
func ParseEnvelopeInfo(envelopeBytes []byte) (*EnvelopeInfo, error)
```

Extracts metadata without returning ciphertext.
