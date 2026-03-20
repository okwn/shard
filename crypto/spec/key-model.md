# SHARD Key Model

## Design Philosophy

The SHARD crypto library is key-version agnostic. The `KeyVersion` field in the envelope is an opaque `uint32` supplied at encryption time. The crypto layer does not interpret, validate, or manage key versions — it only stores and retrieves them.

This separation means:
- **The crypto library never touches raw key material** — it receives only derived or selected keys
- **Key rotation is an application concern** — not a protocol concern
- **Multiple key versions coexist** — old envelopes decrypt with old keys; new envelopes use new keys

## MVP: Direct Encryption vs. Future: KEK/DEK

The current SHARD MVP uses **direct encryption**: the master key is used as the DEK for all secrets. The future architecture uses a **KEK/DEK hierarchy** with key wrapping. Both are compatible with the envelope format — the difference is in how the application maps `KeyVersion` to key material.

| Aspect | MVP (Direct) | Future (KEK/DEK) |
|--------|-------------|-------------------|
| Master key use | DEK (directly encrypts secrets) | KEK (wraps DEKs) |
| Key storage | Env var only | HSM / Vault / KMS |
| DEK storage | In-memory only | Wrapped by KEK, stored in DB |
| Key rotation | Re-encrypt all secrets | Re-wrap DEKs only (no re-encryption) |
| Compromise impact | All secrets exposed | Only DEKs for that KEK version |

The envelope format works identically in both models. The application layer is responsible for the key-to-version mapping.

## Key Version

A `uint32` supplied by the caller. Semantic meaning is entirely application-defined.

**Examples**:

| Application interpretation | Use case |
|---------------------------|----------|
| `version = 0` | Raw master key, no derivation |
| `version = 1` | Master key with KDF info "v1" |
| `version = 2` | Master key with KDF info "v2-rotated-2024" |
| `version = 0xFFFFFFFF` | Special "invalidated key" that always fails decryption |

**Constraints**:
- `version = 0` is valid and MUST be accepted by the application
- No version is "special" to the crypto layer — all are opaque
- Version 0 is only invalid if the application decides it is

## Key Derivation

The crypto layer does NOT perform key derivation. The application is responsible for mapping `KeyVersion` to key material before calling `Decrypt`.

**Recommended pattern**: HKDF-SHA-256

```
key = HKDF-SHA256(
    IKM  = master_secret,
    Salt = application_salt,        // e.g., org ID or tenant ID
    Info = "shard-kdf" || version,  // version as big-endian uint32
    L    = 32
)
```

**Alternative — direct key selection (MVP)**: For the MVP, the application uses the master key directly as the DEK:

```
key = master_secret  // 32 bytes from SHARD_MASTER_KEY env var
```

**Alternative — KMS-based (future)**: In KEK/DEK deployments, the KEK is stored in a KMS, and DEKs are fetched and unwrapped:

```
wrapped_DEK = db.Read(...)
DEK = vault.UnwrapKey(kekID, wrapped_DEK)
```

## Key Hierarchy

```
┌──────────────────────────────────────────────────┐
│              Master Secret (KEK)                  │
│         Stored in HSM / Vault / AWS KMS           │
│               NEVER leaves the KMS                │
└──────────────────────────────────────────────────┘
         │                           │
         │ Wrap(KEK, DEK)            │ Unwrap(KEK, wrapped_DEK)
         ▼                           ▼
┌─────────────────────┐    ┌──────────────────────────────┐
│  DEK (Data Key)      │    │  Wrapped DEK (stored in DB)  │
│  32 bytes, in-memory │    │  40 bytes (32 + 8 ICV)      │
└─────────────────────┘    └──────────────────────────────┘
         │
         │ Encrypt(DEK, ...)
         ▼
┌────────────────────────────────────────────────────┐
│  Secret Envelope                                  │
│  keyVersion: DEK slot identifier                  │
│  ciphertext: encrypted secret value                 │
└────────────────────────────────────────────────────┘
```

The master secret never leaves the KMS. Envelope `KeyVersion` fields refer to DEK slots. The wrapped DEK is stored alongside the ciphertext.

## Key Wrapping (AES-256-KeyWrap, ID 0x0003)

AES-256-KeyWrap (NIST SP 800-38F) is used for encrypting keys with another key. It is **not** for general-purpose data encryption.

```
wrapped = keywrap.Wrap(kek, dek)
dek    = keywrap.Unwrap(kek, wrapped)
```

Properties:
- **Output size**: input size + 8 bytes (ICV)
- **Deterministic**: same (KEK, DEK) always produces the same output — enables key rotation without re-encryption
- **No nonce**: KeyWrap uses an implicit ICV, not a transmitted nonce
- **AAD**: Not used in KeyWrap

The wrapped DEK is stored in the database. The KEK exists only in the KMS.

## Per-Secret Key Derivation (Optional)

For additional per-secret isolation, applications MAY combine the `KeyVersion` with the secret's resource ID to derive a per-secret key:

```
key = HKDF-SHA256(
    IKM  = derived_data_key,
    Salt = "",
    Info = "per-secret" || secret_resource_id,
    L    = 32
)
```

This provides:
- **Forward secrecy**: compromising the data key doesn't expose all secrets
- **Breach isolation**: each secret requires a targeted attack

**Trade-off**: More key derivation operations. Worth it for high-value secrets; overkill for bulk data.

## Envelope KeyVersion in Context

When encrypting a secret:

```
application selects keyVersion = 3
application derives key = HKDF(master, info="v3")
ciphertext = envelope.Encrypt(key=key, keyVersion=3, plaintext=secret, aad=...)
```

The stored envelope carries `keyVersion=3`. On decryption:

```
application reads keyVersion=3 from envelope
application derives key = HKDF(master, info="v3")
plaintext = envelope.Decrypt(key=key, envelope=ciphertext, aad=...)
```

The application is always responsible for version-to-key mapping.

## How the Vault Consumes This Model

The SHARD vault is the authoritative secret storage service. Its key model:

```
Vault startup:
    master_key = read from SHARD_MASTER_KEY env var (32 bytes)
    db.key_version = 1

Create secret:
    nonce = crypto/rand(12)
    aad = buildAAD(secretID, version)
    ciphertext = AES-256-GCM(key=master_key, nonce=nonce, plaintext=secret_value, aad)
    db.store(secretID, version, ciphertext, nonce, key_version=1)

Reveal secret:
    db.lookup(secretID, version)
    aad = buildAAD(secretID, version)
    plaintext = AES-256-GCM(key=master_key, nonce=stored_nonce, ciphertext=stored_ct, aad)
    zero plaintext from memory after use

Rotate master key (future):
    new_master_key = fetch from KMS
    for each secret:
        pt = AES-256-GCM(key=old_master_key, ...)
        ct = AES-256-GCM(key=new_master_key, ...)
        db.update(ct, new_key_version)
```

The vault currently uses direct encryption. Future iterations will:
1. Use a KEK stored in Vault Transit or AWS KMS
2. Generate and store wrapped DEKs per organization
3. Re-wrap DEKs when the KEK rotates (no re-encryption of secrets)

## SDK Consumer Guidance

SDK consumers can use the crypto library at different abstraction levels:

**Level 1 — Direct AES-GCM**: Use `aesgcm.EncryptFromKey` directly. You manage one 32-byte key. Simple but no key rotation.

**Level 2 — Envelope with key versioning**: Use `envelope.Encrypt`/`Decrypt`. The envelope handles serialization. You map `keyVersion` to key material.

**Level 3 — Full KEK/DEK**: Generate DEKs, wrap with KEK (via KMS or Vault), store wrapped DEK + envelope. The most operationally complex but enables key rotation without re-encryption.

## Key Expiry and Rotation

Key expiry is an application-level concern. The crypto layer does not enforce key lifetimes.

Applications SHOULD:
- Track which key versions are active
- Set a maximum lifetime per key version (e.g., 90 days)
- Enforce decryption rejection for expired keys at the application layer
- Plan for re-encryption of all secrets when rotating master keys

**Re-encryption without decryption**: In some KMS setups (e.g., AWS KMS with encrypted DEKs), the KMS can re-wrap DEKs without exposing plaintext. This is a KMS feature, not a crypto layer feature.

## Nonce (IV) Generation

Nonces are generated inside the encrypt operation using `crypto/rand`. The application does not supply or manage nonces.

**Requirements**:
- Nonce generation MUST use a cryptographically secure RNG
- Nonce MUST be unique per key — never reuse a nonce with the same key
- Nonce MUST NOT be derived from key material or plaintext

**For deterministic encryption** (only KeyWrap uses this): Nonce is not applicable. The AES-KW algorithm uses an implicit ICV, not a transmitted nonce.

## AAD (Authenticated Additional Data)

AAD is passed by the caller at both encrypt and decrypt time. It is NOT stored in the envelope.

**Purpose**: Bind the ciphertext to a context that the attacker cannot control.

**SHARD conventions**:

```go
// Secret encryption — binds ciphertext to resource identity and version
aad := fmt.Sprintf("secret:%s:v%d", secretID, version)

// Token encryption — binds to token identity
aad := fmt.Sprintf("token:%s", tokenID)

// Key wrapping — no AAD
aad := []byte{}
```

**Constraints**:
- AAD is NOT encrypted — do not put secrets in AAD
- AAD is authenticated — modification of AAD causes decryption failure
- AAD is caller-supplied — the crypto layer does not validate AAD content
- Empty AAD (`aad = nil` or `aad = []byte{}`) is valid for all methods

## Key Storage Separation

The master secret and encrypted data MUST be stored separately:

| Component       | Storage Location               | Notes |
|-----------------|-------------------------------|-------|
| Master secret   | HSM, KMS, or vault            | Never in code, env files, or DB |
| DEKs            | In-memory only, or encrypted by KEK | |
| Ciphertext      | PostgreSQL (secrets table)    | Only ciphertext here |
| Key version     | In envelope header            | Stored with ciphertext |
| Nonce           | In envelope header            | Stored with ciphertext |
| Plaintext       | Never persisted after decrypt | Zeroed from memory after use |

This separation means a compromised database (which stores only ciphertext) does not expose secret values.
