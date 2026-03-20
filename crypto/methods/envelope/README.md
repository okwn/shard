# SHARD Envelope Format (V1)

The SHARD envelope is a self-describing binary serialization for encrypted data. It combines a magic number, version, algorithm ID, key version, and the encrypted payload into a single contiguous buffer.

## Format

```
Offset  Size  Field            Type       Description
------  ----  -----            ----       -----------
0       8     Magic            uint64 BE  0x5348415244454E56 ("SHARDENV")
8       1     Version          uint8      Always 1
9       2     Algorithm ID    uint16 BE   0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
11      4     Key Version      uint32 BE  Caller-supplied; opaque to the crypto layer
15      2     Nonce Length     uint16 BE  Nonce size in bytes (algorithm-dependent)
17      N     Nonce            bytes       The nonce/IV (12 for AES-GCM, 24 for XChaCha20)
17+N    M     Ciphertext+Tag   bytes       Ciphertext followed by auth tag
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

**Header prefix:** 17 bytes (all fields before the variable-length nonce)
**Full header:** 17 + N bytes (prefix + nonce)
**Minimum envelope:** 17 + N + 16 bytes (prefix + nonce + 16-byte auth tag)

## Algorithm IDs

| ID | Algorithm | Nonce Size |
|----|-----------|------------|
| 0x0001 | AES-256-GCM | 12 bytes |
| 0x0002 | XChaCha20-Poly1305 | 24 bytes |
| 0x0003 | AES-256-KeyWrap | 0 bytes |

## Usage

```go
import "github.com/shardhq/shard-mvp/crypto/methods/envelope"

// Encrypt — selects method, generates nonce, seals
envelopeBytes, err := envelope.Encrypt(key, keyVersion, 0x0001, plaintext, aad)

// Decrypt — parses header, extracts nonce/ciphertext, delegates to method
plaintext, kv, err := envelope.Decrypt(key, envelopeBytes, aad)

// Streaming encrypt — reads all plaintext, seals, returns reader
reader, err := envelope.EncryptStreaming(key, keyVersion, 0x0001, plaintextReader, aad)
```

## Key Version

The `keyVersion` parameter is an opaque `uint32` set by the caller at encryption time. The crypto library does not interpret it — it is returned verbatim during decryption for application-level key rotation. Common patterns:

- DEK rotation: keyVersion = DEK generation counter
- MK rotation: keyVersion = master key version + DEK slot index
- Date-based: keyVersion = YYYYMMDD as integer

## Nonce Generation

`Encrypt` generates a fresh random nonce via the underlying method's `crypto/rand` source. `EncryptStreaming` uses a zero-length nonce (the method must support this; KeyWrap does, AEAD methods do not).

## Reference vs. Production

**Production-ready.** The envelope format is wire-format stable. The algorithm dispatch is clean: unknown algorithm IDs return `ErrUnknownAlgorithm` rather than processing corrupted data.

## Security Notes

- The envelope provides **no cipher suite negotiation**. Both parties must agree on algorithm IDs out-of-band or via a negotiation layer.
- **AAD is passed to the underlying method but NOT stored in the envelope.** The caller must track AAD separately for each operation. SHARD's vault uses `secret:{id}:v{n}` as AAD.
- Key version is unauthenticated — a tampered key version will decrypt with the wrong key version returned, but tag verification still passes only if ciphertext is intact.

## Specification

Full specification: `crypto/spec/envelope-v1.md`
