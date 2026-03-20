# SHARD Protocol — Compatibility and Versioning

## Versioning Model

The SHARD protocol has three independent version axes:

| Axis             | Scope        | Example                        |
|------------------|--------------|--------------------------------|
| Envelope format  | Binary wire  | V1 = 25-byte header prefix + body |
| Method ID        | Algorithm    | 0x0001 = AES-256-GCM          |
| Key version      | Key material | `KeyVersion = 3`               |

These three axes evolve independently. Changing the envelope format does not require changing algorithms. Changing algorithms does not require changing key versions.

## Envelope Format Versions

### V1 (Current)

**Magic**: `SHARDENV` (8 bytes, ASCII: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56)

**Note:** The version byte (1) is at offset 8, NOT part of the magic.

**Parser behavior for unknown version byte**:

```
if version == 0:  reject (reserved)
if version == 1:  use V1 parser
if version >= 2:  reject with ErrUnknownVersion (future envelope)
```

A V1 parser MUST reject V2 envelopes (and vice versa). The different magic number provides a second layer of protection — a V1 parser will reject any non-`SHARDENV` input before version checking.

### V2 (Future — Not Specified)

If V2 is needed, it will be a separate package (`crypto/methods/envelopev2/`) with:
- A new magic number (e.g., `SHARDENV2`)
- Potentially different header structure
- Same `Encrypt`/`Decrypt` interface signature

V1 and V2 implementations will coexist in the same binary. Dispatch is by magic number.

**Trigger conditions for V2**:
- Adding mandatory header fields that cannot be represented in V1
- A method that requires a different envelope structure (e.g., an AEAD with implicit AAD)
- Post-quantum algorithm that needs different key wrapping

**Non-triggering conditions** (do NOT require V2):
- New encryption methods (add ID to method-ids.md)
- New key derivation schemes (application layer)
- New metadata about keys (stored separately from envelope)

## Forward Compatibility

**A V1 reader NEVER encounters a V2 envelope** — V2 will use a different magic number. Therefore, V1 readers are permanently forward-compatible with future versions (which will have different magic numbers).

**V2 readers MUST handle V1 envelopes** by checking magic before version. Implement V2 as a magic-and-version dispatch:

```
parse(raw):
    if raw[0:8] == "SHARDENV" and raw[8] == 1: return parseV1(raw)
    if raw[0:8] == "SHARDENV": return parseV2(raw)  # hypothetical V2
    return ErrUnknownFormat
```

## Backward Compatibility

V1 envelopes are produced by V1 encryptors. If V2 introduces a new envelope format, V1 decryptors will reject V2 payloads (wrong magic → immediate rejection).

**For long-term secret storage**: Envelopes are immutable. A secret encrypted with V1 in 2024 remains a V1 envelope and is decrypted by V1 parsers forever. Migration to a new format requires re-encryption (not in-place upgrade).

## Method Compatibility

Adding a new method (e.g., post-quantum AEAD) does NOT change the envelope format. The new method gets a new ID (e.g., `0x0101`). Old parsers that encounter an unknown ID return `ErrUnknownAlgorithm`.

**Rules for introducing new methods**:
1. Assign a new ID from the registered range (0x0100–0x7FFF)
2. Implement the method in `crypto/methods/<name>/`
3. Document in `method-ids.md`
4. Old parsers that don't know the ID will return `ErrUnknownAlgorithm`
5. New parsers that know the ID can decrypt both old and new envelopes

**Gradual rollout**:
```
Phase 1: Deploy new method ID alongside existing methods (both encryptable)
Phase 2: All new secrets use new method
Phase 3: (Optional) Re-encrypt old secrets with new method
```

## Key Version Compatibility

Key versions are opaque to the crypto layer. The application is responsible for version-to-key mapping.

**Compatibility guarantee**: The application MUST accept all `KeyVersion` values from `0` to `0xFFFFFFFF` inclusive. The crypto layer will pass any version to the application without validation.

**Application responsibility**:
- Maintain a mapping of `KeyVersion` → key material
- Support all historical key versions (old secrets don't get new key versions automatically)
- Reject decryption if key version is known to be expired/revoked

## Parsing Safety

SHARD parsers MUST be written to handle malicious input. The following are required:

| Attack           | Protection                                  |
|-----------------|---------------------------------------------|
| Buffer overflow  | Validate all lengths before slicing          |
| Truncated input  | Check `len(raw) >= expected_min` before use |
| Zero-length nonce | Validate `nonceLen >= 4` before proceeding |
| Oversized nonce  | Reject if `nonceLen > len(raw) - 17`       |
| Zero ciphertext  | Reject if `ciphertextLen < 16` (tag size)   |
| Integer overflow | Use big-endian; len validation prevents wrap |
| Nil panic        | Check for nil input before dereferencing    |

## SDK Compatibility

SDKs in different languages MUST produce byte-for-byte identical envelopes when given identical inputs (same key, nonce, plaintext, AAD, key version, algorithm ID).

**Verified invariants**:
- Magic bytes: exactly `SHARDENV` (8 bytes)
- Version: exactly `1`
- Algorithm ID: exactly as assigned in `method-ids.md`
- Key version: exactly as caller passed
- Nonce length: exactly method's nonce size
- Ciphertext: exactly method's output

**Language-specific notes**:

| Language | Big-endian read | Uint16/Uint32 | Floating point |
|----------|----------------|---------------|----------------|
| Go       | `binary.BigEndian` | `binary.BigEndian` | N/A |
| TypeScript | Manual or DataView | `getUint16BE` / `getUint32BE` | N/A |
| Python   | `int.from_bytes(x, "big")` | Same | N/A |
| Rust     | `u16::from_be_bytes` | `u32::from_be_bytes` | N/A |

## Error Handling

### Crypto Layer Errors (crypto/)

These are the only errors the crypto layer returns:

| Error               | Meaning                                           |
|--------------------|---------------------------------------------------|
| `ErrUnknownAlgorithm` | Method ID not in registry                      |
| `ErrMalformedEnvelope` | Magic mismatch, version != 1, or truncated     |
| `ErrDecryptionFailed` | Tag mismatch OR wrong key OR corrupted ciphertext |
| `ErrKeySize`          | Key is wrong length for the method              |
| `ErrNonceSize`         | Nonce is wrong length for the method            |

**The crypto layer MUST NOT return raw syscall errors or internal errors.** Wrap all internal failures.

### Application Layer Errors

These are added by the application layer:

| Error                  | Meaning                                         |
|------------------------|-------------------------------------------------|
| `ErrKeyVersionExpired` | Key version has passed its expiry date          |
| `ErrKeyNotFound`       | Application doesn't have key material for this version |
| `ErrAADValidation`     | AAD doesn't match expected value                |

### Error Propagation

```
User input → Envelope.Parse → (malformed?)
                          ↓ OK
                       Method.Encrypt → (key wrong length?)
                          ↓ OK
                       nonce generation → (crypto/rand failure?)
                          ↓ OK
                       ciphertext = gcm.Seal → (success)
```

Each layer returns only its own errors. Upper layers do not unwrap lower-layer errors to expose internal state.

## Long-Term Storage Guarantees

SHARD envelopes stored in persistent storage have these guarantees:

1. **Format stability**: V1 envelopes stored today will be readable by V1 parsers indefinitely (the magic never changes for V1)
2. **Algorithm stability**: Old algorithm IDs are never reassigned or deprecated
3. **Key version stability**: Key versions are opaque to the format — they are never interpreted by the parser
4. **No in-place migration**: Upgrading a secret from V1 to V2 requires decryption + re-encryption; the old envelope is discarded

## Migration Checklist

When adding V2 or a new method:

- [ ] New method implemented in `crypto/methods/<name>/`
- [ ] Method ID assigned in `method-ids.md`
- [ ] Test vectors added to `crypto/test-vectors/<name>.json`
- [ ] New magic number chosen and documented
- [ ] V2 parser handles both V1 and V2 envelopes
- [ ] Language SDKs updated to support new format
- [ ] Documentation updated with migration path
- [ ] Re-encryption tooling available for existing secrets
