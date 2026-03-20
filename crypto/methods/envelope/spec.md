# Envelope Format Specification (V1)

## Purpose

The SHARD envelope format is a self-describing binary serialization for encrypted data. It combines:
- A magic number for format identification
- A version byte for format evolution
- An algorithm ID for method dispatch
- A caller-supplied key version for key management
- The nonce and ciphertext in a single contiguous buffer

## Binary Format

```
Offset  Size  Field              Type       Value
------  ----  -----              ----       -----
0       8     Magic              [8]byte    0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56 ("SHARDENV")
8       1     Version            uint8      1
9       2     Algorithm ID       uint16 BE  See method ID table
11      4     Key Version        uint32 BE  Caller-supplied
15      2     Nonce Length       uint16 BE  Nonce bytes (algorithm-dependent)
17      N     Nonce              bytes      First N bytes
17+N    M     Ciphertext+Tag     bytes      Remaining bytes
```

**Header prefix:** 17 bytes (bytes 0–16, all fields before the variable-length nonce)
**Full header:** 17 + N bytes (prefix + nonce)
**Minimum envelope:** 17 + N + 16 bytes (prefix + nonce + 16-byte auth tag for AEAD methods)

## Magic Number

The magic is exactly **8 bytes**: `0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56` = ASCII "SHARDENV".

**Important:** The version byte (value `1`) is at offset 8, NOT part of the magic. The magic identifies the format; the version identifies the format version.

In code, the magic is expressed as:
- `MagicBytes = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}` (explicit byte array)
- `Magic = int64(0x5348415244454E56)` (int64 representation, lower 8 bytes = "SHARDENV")

The magic identifies this as a SHARD envelope (not a raw ciphertext, not another format).

## Version

Currently always `1`. All other values are reserved. If a future version is needed, it would require a new envelope package (`envelopev2/`) and a new method registration scheme.

## Algorithm ID

Registered IDs:

| ID       | Name                  | Nonce Size | Reference |
|----------|-----------------------|------------|-----------|
| 0x0001   | AES-256-GCM           | 12 B       | NIST SP 800-38D |
| 0x0002   | XChaCha20-Poly1305    | 24 B       | RFC 8439 |
| 0x0003   | AES-256-KeyWrap       | 0 B        | NIST SP 800-38F |

## Key Version

An opaque `uint32` supplied by the caller at encryption time. The crypto library does not interpret this value — it is intended for application-level key rotation:

```
keyVersion=1 → key derived with version=1 context
keyVersion=2 → key derived with version=2 context
```

## Nonce Handling

The nonce is generated INSIDE the method's `EncryptFromKey` call using `crypto/rand`. It is then prepended to the ciphertext in the envelope.

For methods that require a caller-supplied nonce (not used in SHARD but supported by the interface), the `Decrypt` path accepts the nonce from the envelope.

## AAD in Envelope Encryption

AAD is NOT stored in the envelope. The caller supplies AAD at both encrypt and decrypt time. This design keeps the envelope format minimal and allows AAD to be derived contextually.

Common AAD patterns for SHARD:
```
aad = "secret:{resource-id}:v{version}"   # Per-secret binding
aad = "token:{token-id}"                   # Per-token binding
aad = ""                                    # No binding
```

## Streaming

The envelope package provides `EncryptStreaming` for cases where the total plaintext size is unknown or too large to hold in memory. It uses `io.Reader` and `io.Writer` internally and produces a seekable `io.Reader` of the full envelope.

## Extensibility

The envelope format is NOT designed to be extended with additional header fields. If additional metadata is needed, it should be:
1. Added to AAD (authenticated but not stored in envelope), OR
2. Stored alongside the envelope in application-level metadata, OR
3. Require a version 2 envelope with a new magic number

## Implementation Notes

- All multi-byte integers are big-endian (network byte order)
- `NonceLen` field is the source of truth for extracting the nonce from the envelope body
- The envelope package delegates actual crypto to registered method implementations
- The global registry is initialized lazily on first use
