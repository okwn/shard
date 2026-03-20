# SHARD Protocol Overview

## What SHARD Protocol is

SHARD Protocol is a **versioned, algorithm-agnostic authenticated encryption envelope format**. It defines a binary format for encrypted payloads that carries everything needed to decrypt and verify ciphertexts — without coupling that format to any particular algorithm, key management system, or transport.

Think of it as a structured, typed serialization for encrypted blobs — a "protocol" in the formal sense: a defined way of structuring bytes so that senders and receivers agree on what each byte means.

## What it is not

- It is **not** a secrets management product
- It is **not** a key management system
- It does **not** handle key storage, rotation, or derivation
- It does **not** authenticate users or authorize access

## Why a protocol layer matters

Most encryption code is written like this:

```
encrypt(key, plaintext) → ciphertext
decrypt(key, ciphertext) → plaintext
```

This works, but it leaves critical questions unanswered:

- **What key version was used?** If you rotate keys, old ciphertexts are unreadable with no migration path.
- **What algorithm was used?** Swapping AES-GCM for ChaCha20 requires changing the whole application.
- **Is this the right key?** There's no metadata binding the ciphertext to its identity.
- **Can I detect tampering?** Non-authenticated encryption (e.g., AES-CBC alone) doesn't tell you if ciphertext was modified.

SHARD Protocol answers these questions at the format level:

```
envelope = version(1) || algorithm_id || key_version || nonce || ciphertext
```

A decrypting party can inspect the envelope header, select the correct key, verify the algorithm, and attempt decryption — all before processing.

## The three SHARD products and their relationship to the protocol

```
┌─────────────────────────────────────────────────────────────┐
│                     SHARD Platform                          │
│                                                             │
│  ┌──────────────────────┐    ┌──────────────────────────┐  │
│  │  SHARD Protocol     │    │    SHARD Vault            │  │
│  │                     │    │                            │  │
│  │  Encryption spec    │    │  Secrets management API    │  │
│  │  Reference impl     │    │  Secret lifecycle         │  │
│  │  SDKs (Go, TS/JS)  │    │  RBAC + audit             │  │
│  │                     │    │  Uses SHARD Protocol      │  │
│  │  ─────────────────  │    │  for secret encryption    │  │
│  │  Standalone         │    │                            │  │
│  │  No vault needed    │    │  ────────────────────────  │  │
│  │                     │    │  Requires vault running     │  │
│  └──────────────────────┘    └──────────────────────────┘  │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │                   SHARD SDKs                           │  │
│  │  Go + TypeScript/Javascript                            │  │
│  │  Protocol layer: standalone encryption                 │  │
│  │  Vault layer: full secrets API client                 │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

**SHARD Protocol** can be used completely independently of SHARD Vault. A Go service can encrypt database fields using SHARD Protocol without ever calling a SHARD Vault API.

**SHARD Vault** uses SHARD Protocol as its encryption substrate. All secret values stored by the vault are encrypted using the SHARD Protocol envelope format.

**SHARD SDKs** expose both layers: the protocol API for direct encryption, and the vault API for full secrets management.

## Protocol design goals

| Property | What it means |
|----------|--------------|
| **Versioned** | The format has a version byte. Future versions (V2, V3) can coexist with V1. |
| **Algorithm-agnostic** | Any AEAD algorithm can be registered by numeric ID. AES-256-GCM is V1's default. |
| **Key-versioned** | Each envelope carries a `key_version` field opaque to the protocol. Callers use it to select the right decryption key. |
| **Authenticated** | Only AEAD algorithms (which provide authentication) are allowed in the registry. |
| **Transport-agnostic** | Envelopes are plain bytes. HTTP, gRPC, message queues, file storage — any transport works. |
| **Minimal overhead** | V1 adds 25 bytes + nonce (12 bytes for AES-GCM) = 37 bytes overhead for a typical ciphertext. |

## Envelope structure (V1)

```
Byte:  0         15        16   17-18   19-22    23-24    25-36        37+
       ┌──────────┬──────────┬────┬────────┬────────┬──────────┬──────────┬────
       │ magic    │ version  │alg │kv      │nlen    │ nonce    │ ciphertext│
       │SHARD-ENV-│ 0x01    │ID  │uint32  │uint16  │ 12 bytes │          │
       │V1 (16B)  │          │    │        │        │          │          │
       └──────────┴──────────┴────┴────────┴────────┴──────────┴──────────┴────
```

## Algorithm registry

| ID | Algorithm | Status |
|----|-----------|--------|
| `0x0001` | AES-256-GCM | Default in V1 |
| `0x0002` | ChaCha20-Poly1305 | Future |
| `0x0003` | AES-256-GCM-SIV | Future |

New algorithms are registered by implementing the `Algorithm` interface and calling `RegisterAlgorithm`. The registry is global and thread-safe.

## Key versioning and rotation

`key_version` is a `uint32` stored in the envelope. The protocol does not interpret it — it is entirely opaque to the encryption layer.

Use key versioning for:

1. **Key rotation** — decrypt old ciphertexts with the old key version, re-encrypt with `key_version+1`
2. **Multi-key environments** — different tenants or services use different key versions
3. **Audit** — knowing which key was in use when is part of compliance records

The protocol does not manage keys. Key material and rotation schedules are the caller's responsibility.

## Authenticated Additional Data (AAD)

AAD binds ciphertext to semantic context. If AAD is provided during encryption, it must be provided identically during decryption — otherwise decryption fails.

Common AAD patterns:

| Use case | AAD example |
|----------|-------------|
| Document encryption | `"doc:{document_id}:v{version}"` |
| Field-level encryption | `"user:{user_id}:field:{field_name}"` |
| Tenant isolation | `"tenant:{tenant_id}"` |
| Message authentication | `"message:{message_id}"` |

The protocol treats AAD as opaque bytes. It is never stored in the envelope — both parties must know it independently.

## SDKs

### Go

```go
import "github.com/shardhq/shard-mvp/packages/shard-protocol"

// Standalone encryption (no vault)
ciphertext, _ := protocol.Encrypt(keyVersion, key, plaintext, aad)
plaintext, kv, _ := protocol.Decrypt(key, ciphertext)

// Via SDK (includes vault client)
import "github.com/shardhq/shard-mvp/packages/shard-sdk-go/vault"
```

### TypeScript / JavaScript

```typescript
import { encrypt, decrypt } from "@shardhq/sdk/protocol";

// Standalone encryption (no vault)
const envelope = await encrypt(keyVersion, keyBuffer, plaintext, aad);
const { plaintext, keyVersion } = await decrypt(keyBuffer, envelope);

// Via SDK (includes vault client)
import { VaultClient } from "@shardhq/sdk/vault";
const vault = new VaultClient("https://vault.example.com", { token: "..." });
```

## Reference implementation locations

| Language | Package |
|----------|---------|
| Go | `packages/shard-protocol/protocol.go` |
| TypeScript | `packages/shard-sdk-js/src/protocol/index.ts` |

Both implementations produce and consume identical V1 envelopes. A ciphertext produced by the Go implementation can be consumed by the TypeScript implementation and vice versa.

## Future extensions

- **Algorithm IDs** `0x0002` and `0x0003` reserved for ChaCha20-Poly1305 and AES-GCM-SIV
- **V2 format** will use a different magic number, allowing V1 and V2 to coexist
- **Key derivation** may be added as an optional caller layer (KDF not in protocol scope)
- **Compression** may be added as an optional pre-encryption step (not in V1)
