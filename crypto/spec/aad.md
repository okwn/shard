# Additional Authenticated Data (AAD) Protocol Specification

## Overview

Additional Authenticated Data (AAD) is used in SHARD's AES-GCM encryption to cryptographically bind ciphertext to a specific resource identity. This prevents ciphertext置换 attacks where a valid ciphertext from one secret could be used to decrypt another.

## Why AAD Matters

Without AAD binding, an attacker who gains access to ciphertext could potentially:
1. Copy a ciphertext from one secret to another
2. If the same key is used, the plaintext would be revealed

With AAD binding, this attack fails because:
- The ciphertext is bound to a specific `secret_id:version`
- Decryption requires knowledge of the AAD
- Even with the correct key and nonce, wrong AAD causes authentication failure

## AAD Format

SHARD uses the following AAD format:

```
secret:{secret_id}:v{version_number}
```

### Examples

| secret_id | version | AAD String | AAD (UTF-8 hex) |
|-----------|---------|------------|------------------|
| `abc123` | 1 | `secret:abc123:v1` | `7365637265743a6162633132333a7631` |
| `my-api-key` | 3 | `secret:my-api-key:v3` | `7365637265743a6d792d6170692d6b65793a7633` |
| `db-password` | 7 | `secret:db-password:v7` | `7365637265743a64622d70617373776f72643a7637` |

## When AAD is Required

### Required: Secret Encryption

**All secret encryption in SHARD MUST use AAD** to bind the ciphertext to the specific secret identity. This is enforced by the Go backend's `buildAAD()` function which constructs AAD from secret ID and version.

```go
// Go backend AAD construction
func buildAAD(secretID string, version int32) string {
    return fmt.Sprintf("secret:%s:v%d", secretID, version)
}
```

### Optional: General Purpose Encryption

For non-secret data, AAD may be omitted. The SDK allows encryption without AAD for backwards compatibility:

```typescript
// Without AAD (backwards compatible)
const result = await encrypt(key, plaintext);

// With AAD (required for SHARD secrets)
const aad = new TextEncoder().encode('secret:my-secret:v1');
const result = await encrypt(key, plaintext, { aad });
```

## SDK Requirements

### JavaScript/TypeScript SDK

The JS SDK supports AAD via `@noble/ciphers/aes` `gcm()` constructor:

```typescript
// AAD is passed to the gcm() constructor
const cipher = gcm(key, nonce, aad);
cipher.encrypt(plaintext);
```

**Important:** AAD must be provided during decryption if it was used during encryption. Omitting AAD during decryption of an AAD-encrypted ciphertext will cause authentication failure.

### Go SDK

Go uses `crypto/cipher.NewGCM` which accepts AAD in the Seal/Unseal operations:

```go
// Go AAD encryption
aad := []byte(fmt.Sprintf("secret:%s:v%d", secretID, version))
ciphertext := gcm.Seal(plaintext, nonce, aad, nil)

// Go AAD decryption
plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
```

## Cross-Language Compatibility

### Test Vector Format

Cross-language AAD test vectors use fixed nonces for deterministic verification:

```json
{
  "id": "aad-basic-roundtrip",
  "key": "0001020304050607...",
  "nonce": "000000000000000000000000",
  "plaintext": "48656c6c6f20776f726c64",
  "aad": "7365637265743a6162633a7631",
  "expected_ciphertext": "5a22deeb4a47a89c..."
}
```

See `crypto/test-vectors/aesgcm-aad.json` for comprehensive test vectors.

### Verification Checklist

When implementing AAD support in a new SDK:

- [ ] Encrypt with AAD produces valid ciphertext+tag
- [ ] Decrypt with correct AAD recovers plaintext
- [ ] Decrypt with wrong AAD fails with authentication error
- [ ] Decrypt without AAD (was used during encrypt) fails
- [ ] Same plaintext with different AAD produces different ciphertext
- [ ] AAD is not included in ciphertext (verified separately)

## Runtime Compatibility

### Node.js Support

| Node.js Version | AAD Support | Notes |
|----------------|-------------|-------|
| 18.x | Full | Uses native crypto |
| 19.x | Full | Uses native crypto |
| 20.x+ | Full | Uses native crypto |

### Browser Support

| Browser | AAD Support | Notes |
|---------|-------------|-------|
| Chrome 90+ | Full | Web Crypto API |
| Firefox 90+ | Full | Web Crypto API |
| Safari 15+ | Full | Web Crypto API |
| Edge 90+ | Full | Web Crypto API |

### React Native

React Native's `crypto` polyfill supports AAD via Web Crypto API. Verify with:

```typescript
const result = await crypto.subtle.encrypt(
  { name: 'AES-GCM', iv: nonce, additionalData: aad },
  key,
  plaintext
);
```

### Deno

Deno has full Web Crypto API support with AAD.

## Error Handling

When AAD mismatch occurs, decryption MUST fail. The error message varies by implementation:

| Implementation | Error Message |
|----------------|---------------|
| Go | `cipher: message authentication failed` |
| JS (noble) | `aes/gcm: invalid ghash tag` |
| JS (WebCrypto) | `DOMException: Unsupported state` or similar |

**Important:** Never reveal the expected AAD in error messages to prevent oracle attacks.

## Security Notes

1. **AAD is NOT encrypted**: AAD is only authenticated, not confidentiality-protected. Do not put secrets in AAD.

2. **AAD uniqueness**: While AAD doesn't need to be unique like a nonce, reusing the same (key, nonce, AAD) tuple breaks confidentiality. Use random nonces.

3. **AAD binding**: AAD binds the ciphertext to application context. Without correct AAD, decryption fails even if all other parameters are correct.

4. **Version tracking**: The version component of AAD allows distinguishing between different versions of the same secret (e.g., after rotation).

## References

- [NIST SP 800-38D](https://csrc.nist.gov/publications/detail/sp/800-38d/final) - AES-GCM specification
- [Go crypto/cipher](https://pkg.go.dev/crypto/cipher#GCM) - Go GCM implementation
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto) - Browser crypto API
