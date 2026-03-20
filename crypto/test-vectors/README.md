# SHARD Crypto Test Vectors

This directory contains stable, versioned test vectors for all cryptographic methods in the SHARD crypto library. These vectors serve three purposes:

1. **Interoperability**: SDK implementations in other languages can use these vectors to verify byte-for-byte compatibility with the Go reference implementation
2. **Regression testing**: Any change to the crypto implementation must pass these vectors
3. **Specification validation**: Each vector documents the exact expected output for a given input

## Directory Structure

```
test-vectors/
├── README.md                              # This file
├── aesgcm/
│   └── vectors.json                       # AES-256-GCM KAT + roundtrip vectors
├── xchacha20poly1305/
│   └── vectors.json                       # XChaCha20-Poly1305 KAT + roundtrip vectors
├── keywrap/
│   └── vectors.json                       # AES-256-KeyWrap KAT + roundtrip vectors
├── envelope/
│   ├── valid-vectors.json                 # Valid envelope examples (computed)
│   ├── malformed-vectors.json             # Invalid inputs and expected errors
│   └── fixtures/                          # Binary payload fixtures (hex-encoded)
│       ├── valid-minimal.hex/.json        # Minimal 5-byte plaintext envelope
│       ├── valid-secret-pattern.hex/.json # Realistic secret encryption
│       ├── valid-token-value.hex/.json   # Token value encryption
│       └── malformed-*.hex                # Malformed input hex samples
└── compatibility/
    ├── v1-vectors.json                   # V1-only format compatibility
    └── cross-method-vectors.json         # Multi-method envelope tests
```

## Test Vector Format

All test vectors are JSON. Each vector includes:

- **Canonical source**: Where the vector came from (NIST, RFC, or generated)
- **Exact inputs**: Hex-encoded key, nonce, plaintext, AAD
- **Exact expected outputs**: Hex-encoded ciphertext, tag
- **Metadata**: Name, description, security properties tested

## Test Vector Sources

| Source | Authority | Use |
|--------|-----------|-----|
| NIST SP 800-38D | NIST | AES-GCM KAT |
| NIST SP 800-38F | NIST | AES-KeyWrap KAT |
| RFC 8439 | IETF | XChaCha20-Poly1305 KAT |
| Generated | This project | Envelope format, cross-method |

**Generated vectors** are computed by the Go reference implementation. They are correct by construction but are included as regression targets.

## Method ID Reference

| ID | Method | File |
|----|--------|------|
| `0x0001` | AES-256-GCM | `aesgcm/vectors.json` |
| `0x0002` | XChaCha20-Poly1305 | `xchacha20poly1305/vectors.json` |
| `0x0003` | AES-256-KeyWrap | `keywrap/vectors.json` |

## Envelope Format Reference

```
Offset  Size  Field          Type        Description
------  ----  -----          ----        -----------
  0      8   Magic          [8]byte     0x5348415244454E56 ("SHARDENV")
  8      1   Version        uint8       Always 1
  9      2   Algorithm ID  uint16      0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
 11      4   Key Version   uint32      Caller-supplied; opaque to crypto layer
 15      2   Nonce Length  uint16      Nonce size in bytes (algorithm-dependent)
 17     N    Nonce         [N]byte     Method-specific nonce
 17+N    M    Ciphertext   [M]byte     AEAD output: ciphertext || auth tag
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

## Using Test Vectors in Tests

Each test file has a corresponding `_test.go` file in the same package that loads and validates the vectors:

```go
// crypto/methods/aesgcm/aead_test.go
func TestVectors(t *testing.T) {
    vectors, err := LoadVectors("test-vectors/aesgcm/vectors.json")
    if err != nil {
        t.Fatalf("failed to load vectors: %v", err)
    }
    for _, v := range vectors.Tests {
        ct, err := EncryptFromKey(v.Key, v.Plaintext, v.AAD)
        if err != nil {
            t.Fatalf("encrypt failed: %v", err)
        }
        if !bytes.Equal(ct, v.Ciphertext) {
            t.Errorf("ciphertext mismatch for %s", v.Name)
        }
    }
}
```

## Stable vs. Ephemeral Vectors

**Stable vectors** (NIST, RFC) are permanently assigned and never change. Their algorithm/method/version is fixed.

**Generated vectors** may be regenerated if the implementation changes. When regenerated:
1. The old vector set is archived in `archive/YYYY-MM-DD/`
2. New vectors are committed with updated checksums
3. Any SDK using the old checksums must update to the new values

## Compatibility Guarantees

SHARD envelopes are byte-for-byte stable for a given:
- Method ID
- Key version
- Nonce (for non-deterministic methods)
- Plaintext
- AAD

Changing any of these produces a different envelope. There is no "compatible update" mechanism — migration requires decryption + re-encryption.

## Cross-Language SDK Requirements

SDKs in any language MUST produce identical output when given identical inputs. Verified invariants:

- Magic: exactly `0x53484152_4445_4E56_5631`
- Version: exactly `1`
- Algorithm ID: exactly as assigned
- Key version: exactly as caller passed
- Nonce: exactly as generated (for stateless methods, nonce is random — this is a non-verifiable invariant)
- Ciphertext: exactly as method produces

The nonce is **random** for AEAD methods — stateless encryptors produce different ciphertexts each run. Roundtrip tests verify correctness; they do not verify bit-exact output for stateless calls.

For **deterministic methods** (KeyWrap), the same inputs ALWAYS produce the same output. Cross-SDK compatibility is verifiable for KeyWrap.

## Validation Checklist

Before shipping an SDK or changing a crypto implementation:

- [ ] All NIST/IETF KAT vectors pass
- [ ] All generated roundtrip vectors pass
- [ ] All malformed input vectors produce the expected error
- [ ] Envelope parsing is bounds-checked (no panics on any input)
- [ ] Key version is returned verbatim through encrypt/decrypt cycle
- [ ] No allocation patterns that leak key material or plaintext
