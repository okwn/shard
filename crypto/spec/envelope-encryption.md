# SHARD Envelope Encryption

## Overview

Envelope encryption is a pattern for protecting data with a two-layer key architecture. It is the foundation of how SHARD encrypts secrets and how the broader SHARD protocol handles key management at scale.

This document explains:
- Direct encryption vs. envelope encryption
- How the envelope format works
- How SHARD's key hierarchy maps to the envelope model
- How SDK consumers can use the envelope safely
- How future KMS/Vault integration fits

## Direct Encryption

In direct encryption, a single key encrypts plaintext directly:

```
plaintext → Encrypt(key, nonce, plaintext, aad) → ciphertext
```

The key is used directly — no intermediaries. This pattern is simple and appropriate when:
- There is only one key
- Key rotation is not needed
- There is no key hierarchy

**SHARD MVP use of direct encryption:** The vault's master key is used directly as the DEK. Every secret is encrypted with the same master key. This is a deliberate simplification for the MVP — it avoids the complexity of key derivation and key wrapping until the system matures.

## Envelope Encryption

Envelope encryption adds an outer layer that wraps both the encrypted data and metadata needed to decrypt it:

```
plaintext → Encrypt(DEK, nonce, plaintext, aad) → ciphertext
DEK       → Wrap(KEK, DEK)                     → wrapped DEK

envelope = Magic || Version || AlgorithmID || KeyVersion || Nonce || Ciphertext || wrapped DEK
```

The envelope contains everything needed to decrypt — the algorithm ID tells which method to use, and the key version tells the application which KEK to use for unwrapping.

### Why Envelope Encryption?

1. **Key rotation without re-encryption of data**: Only the DEK needs to be re-wrapped when rotating the KEK. Large ciphertexts do not need to be decrypted and re-encrypted.

2. **Algorithm agility**: The envelope header identifies the algorithm. Migrating from AES-GCM to XChaCha20-Poly1305 does not require a new format.

3. **Key hierarchy support**: A single KEK can protect many DEKs. The KEK can be stored in an HSM while DEKs are stored (encrypted) in a database.

4. **Audit-friendly**: Each ciphertext carries its own key version — audit logs can record which key version was used without joining against a key store.

5. **Portability**: The envelope is a self-describing binary blob. It can be stored anywhere, transmitted over any channel, and decrypted by any party with the correct KEK.

## SHARD Envelope Format

Every SHARD-encrypted payload uses the same binary envelope:

```
Offset  Size  Field          Type        Description
------  ----  -----          ----        -----------
  0      8   Magic          [8]byte     "SHARDENV" — identifies format
  8      1   Version        uint8       Always 1
  9      2   Algorithm ID   uint16      0x0001=AES-GCM, 0x0002=XChaCha20, etc.
 11      4   Key Version    uint32      Caller-supplied; opaque to crypto layer
 15      2   Nonce Length  uint16      Size of the nonce in bytes
 17     N    Nonce          [N]byte     Cryptographic nonce (from crypto/rand)
 17+N    M    Ciphertext    [M]byte     AEAD output: ciphertext || auth tag
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

The envelope does NOT contain the DEK. In the SHARD model, the DEK is managed by the application layer (vault or SDK consumer). The envelope carries the `KeyVersion` — the application maps this to the correct DEK.

## Envelope Encryption Flow

### Encrypting (SHARD Vault pattern)

```
1. application selects KeyVersion = v (from current key schedule)
2. application retrieves or derives DEK for version v
3. application generates AAD = "secret:{id}:v{version}"
4. application calls envelope.Encrypt(DEK, KeyVersion=v, AlgorithmID=0x0001, plaintext, aad)
5. application stores envelope bytes in the secrets table
```

The vault does NOT store the DEK. It stores only the `KeyVersion` (in the envelope header) and the ciphertext.

### Decrypting (SHARD Vault pattern)

```
1. application reads KeyVersion = v from envelope header
2. application retrieves or derives DEK for version v
3. application reads AAD = "secret:{id}:v{version}" (from the secret record, not the envelope)
4. application calls envelope.Decrypt(DEK, envelope_bytes, aad)
5. if decryption succeeds, plaintext is returned
6. plaintext is zeroed from memory after use
```

### Key Version to Key Material

The crypto layer never maps `KeyVersion` to key material — that is always the application's responsibility.

```
KeyVersion → application → DEK
```

The recommended pattern is HKDF:

```
DEK = HKDF-SHA256(
    IKM  = master_secret,
    Salt = org_id,
    Info = "shard-kek" || big-endian(keyVersion),
    L    = 32
)
```

## Direct Encryption in the MVP

The current SHARD MVP uses direct encryption:

```
master_key = 32 bytes from SHARD_MASTER_KEY env var
ciphertext = AES-256-GCM(key=master_key, nonce=random, plaintext=secret_value, aad=buildAAD(secretID, version))
store ciphertext, nonce, key_version in DB
```

**Why direct encryption for MVP:**
- Simpler implementation — fewer failure modes
- No key wrapping complexity
- All secrets share one key (acceptable for MVP scale)
- Can be migrated to KEK/DEK later

**Limitations of MVP approach:**
- Rotating the master key requires re-encrypting every secret
- No algorithm agility (all secrets use the same algorithm)
- No per-secret key isolation
- All-or-nothing compromise model

These limitations are addressed in the future KEK/DEK design.

## Future KEK/DEK Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                         KEK (Master Key)                      │
│              Stored in HSM / Vault / AWS KMS                  │
│                    NEVER leaves the KMS                        │
└──────────────────────────────────────────────────────────────┘
              │                                    │
              │ Wrap(KEK, DEK)                    │ Unwrap(KEK, wrapped_DEK)
              ▼                                    ▼
┌─────────────────────────────┐      ┌──────────────────────────────┐
│  DEK (Data Encryption Key)   │      │  Wrapped DEK (stored in DB)   │
│  32 bytes, in-memory only    │      │  Stored alongside ciphertext  │
└─────────────────────────────┘      └──────────────────────────────┘
              │                                    │
              │ Encrypt(DEK, ...)                 │
              ▼                                    ▼
     ┌────────────────┐                 ┌──────────────────────────────┐
     │   Secret 1     │                 │  Envelope:                   │
     │   Envelope     │                 │  - keyVersion: DEK id        │
     │                │                 │  - ciphertext: secret value  │
     │                │                 │  - wrapped DEK: keyVersion   │
     └────────────────┘                 └──────────────────────────────┘
```

**Key wrapping** (AES-256-KeyWrap, ID 0x0003) protects DEKs before storage:

```
wrapped_DEK = keywrap.Wrap(KEK, DEK)
```

The wrapped DEK is stored in the database alongside the envelope. The KEK never leaves the HSM. If the database is compromised, the wrapped DEKs are useless without the KEK.

### Envelope with Key Wrapping

In the KEK/DEK model, the envelope `KeyVersion` field refers to a DEK slot. The application:

```
Encrypt:
    DEK = Unwrap(KEK, wrapped_DEK)
    env = envelope.Encrypt(DEK, KeyVersion=dek_slot, ...)
    store env + wrapped_DEK

Decrypt:
    DEK = Unwrap(KEK, wrapped_DEK)
    env = envelope.Decrypt(DEK, env_bytes, ...)
```

Note: In this model, the envelope `KeyVersion` is a DEK identifier, not the KEK version. The KEK version is managed by the KMS and never appears in stored data.

### DEK Rotation

With envelope encryption, rotating the KEK is cheap:

```
for each wrapped_DEK:
    DEK = Unwrap(old_KEK, wrapped_DEK)
    new_wrapped_DEK = Wrap(new_KEK, DEK)
    store new_wrapped_DEK
```

No re-encryption of secret values is needed. Only the KEK needs to be rotated in the HSM.

Re-encrypting secrets with a new DEK (not KEK rotation) still requires decryption + re-encryption, but this is an independent operation.

## SDK Consumer Patterns

SDK consumers can use SHARD's cryptographic library at different levels of abstraction.

### Pattern A: Direct Encryption (Simplest)

For applications that only need to encrypt values locally, without key management:

```go
import "github.com/shardhq/shard-mvp/crypto/methods/aesgcm"

// Generate a 32-byte master key. Store this securely — it cannot be recovered.
key := make([]byte, 32)
io.ReadFull(rand.Reader, key)

// Encrypt
ciphertext, nonce, err := aesgcm.EncryptFromKey(key, plaintext, aad)

// Decrypt
plaintext, err := aesgcm.DecryptToKey(key, ciphertext, nonce, aad)
```

This is the same pattern as the MVP. The SDK consumer manages a single key.

### Pattern B: Envelope Encryption (Recommended for Production)

For applications that need key rotation, algorithm agility, or shared key management:

```go
import "github.com/shardhq/shard-mvp/crypto/methods/envelope"

// Encrypt
// keyVersion is an opaque uint32 chosen by the application
envelopeBytes, err := envelope.Encrypt(key, keyVersion=1, methodID=0x0001, plaintext, aad)

// Decrypt
plaintext, kv, err := envelope.Decrypt(key, envelopeBytes, aad)
if kv != 1 { /* key rotation check */ }
```

The caller manages the key-to-version mapping. The envelope handles serialization.

### Pattern C: Key Wrapping (For Key Management Systems)

For applications building a key hierarchy or integrating with a KMS:

```go
import "github.com/shardhq/shard-mvp/crypto/methods/keywrap"

// Wrap a DEK with a KEK (the KEK might come from a KMS SDK call)
wrapped, err := keywrap.Wrap(kek, dek)

// Unwrap before use
dek, err := keywrap.Unwrap(kek, wrapped)
```

KeyWrap (AES-256-KeyWrap, ID 0x0003) is deterministic. The same KEK wrapping the same DEK always produces the same output. This enables:
- Audit of which KEK protects which DEK
- Key verification without decryption
- Re-wrapping with a new KEK without touching the DEK

## KMS/Vault Integration (Future)

The current SHARD implementation does NOT include KMS integration. This is intentional — the MVP focuses on correct cryptography and envelope structure before tackling the operational complexity of key management infrastructure.

Future integration points for KMS/Vault:

| Component | Integration Point | Description |
|-----------|-----------------|-------------|
| KEK storage | `vault.Service` interface | KEK is fetched from Vault transit engine or AWS KMS |
| Key rotation | `kms.RotateKey()` | Rotates the master key in the HSM; re-wraps DEKs |
| DEK unwrap | `vault.UnwrapKey()` | DEKs are unwrapped on demand, not stored in plaintext |
| Audit | KMS audit log | Key operations are logged by the KMS, not SHARD |
| Key expiry | KMS key policy | Key validity is enforced by the KMS, not SHARD |

The envelope format is already compatible with KMS integration — the `KeyVersion` field maps naturally to a KMS key ID or version. The application layer (vault service) is where KMS integration will be added.

## Method Selection Guide

| Use case | Recommended method |
|----------|-------------------|
| Default for all new development | AES-256-GCM (`0x0001`) |
| Platforms without AES-NI (ARM, WASM) | XChaCha20-Poly1305 (`0x0002`) |
| Wrapping keys (DEK → KEK) | AES-256-KeyWrap (`0x0003`) |
| Post-quantum resistance needed | Future method (`0x0100`, not yet assigned) |

## Security Properties Summary

| Property | Direct Encryption | Envelope + KEK/DEK |
|----------|-----------------|---------------------|
| Confidentiality | AEAD provides semantic security | AEAD + KMS key isolation |
| Integrity | Auth tag prevents tampering | Auth tag + KMS access control |
| Key rotation | Requires re-encryption | KEK rotation: re-wrap DEKs only |
| Compromise scope | All secrets exposed | Only DEKs for compromised key version |
| Key management | Single key, manual rotation | Hierarchical, KMS-managed |

## See Also

- `crypto/spec/key-model.md` — Key versioning, HKDF derivation, AAD conventions
- `crypto/spec/envelope-v1.md` — Binary format, parsing algorithm, security properties
- `crypto/spec/compatibility.md` — Forward/backward compatibility, parsing safety
- `crypto/methods/envelope/README.md` — Usage examples, streaming, method dispatch
- `crypto/methods/keywrap/README.md` — Key wrapping usage, KEK/DEK hierarchy
- `crypto/methods/aesgcm/README.md` — AES-256-GCM reference vs production notes
- `crypto/methods/xchacha20poly1305/README.md` — XChaCha20-Poly1305 platform guidance
