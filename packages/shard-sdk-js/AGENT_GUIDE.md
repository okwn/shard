# SHARD JS/TS SDK Agent Guide

This guide is for any coding agent developing the SHARD JavaScript/TypeScript SDK (`packages/shard-sdk-js/`).

## Overview

The SHARD JS/TS SDK provides a typed TypeScript client for the SHARD Vault API, including cryptographic primitives for client-side encryption.

**Status:** Mostly complete. Protocol and crypto layers are working. AAD support is implemented. Tests pass.

## Directory Structure

```
packages/shard-sdk-js/
├── AGENT_GUIDE.md           ← This file
├── README.md                ← User-facing README
├── package.json
├── tsconfig.json
├── vitest.config.ts
│
├── src/
│   ├── index.ts            ← Main SDK entry point (ShardSDK, createSDK)
│   │
│   ├── protocol/           ← Low-level protocol (envelope format)
│   │   ├── constants.ts    ← SHARD_MAGIC, FORMAT_VERSION, AlgorithmID, ALGORITHMS
│   │   ├── types.ts       ← Envelope, EncryptOptions, ProtocolError
│   │   ├── envelope.ts     ← parseHeader, parse, serialize, toJSON
│   │   └── index.ts
│   │
│   ├── crypto/             ← Cryptographic primitives
│   │   ├── encrypt.ts     ← encrypt(), decrypt() — @noble/ciphers (AES-GCM, XChaCha20, KeyWrap)
│   │   ├── nonce.ts       ← generateNonce()
│   │   ├── keyring.ts     ← deriveKey(), validateKey(), HKDF
│   │   ├── types.ts        ← KeyRing class, EncryptResult
│   │   └── index.ts
│   │
│   ├── api/               ← HTTP transport and domain clients
│   │   ├── client.ts      ← Client class with retry
│   │   ├── organizations.ts
│   │   ├── projects.ts
│   │   ├── environments.ts
│   │   ├── secrets.ts
│   │   ├── tokens.ts
│   │   ├── audit.ts
│   │   └── index.ts
│   │
│   └── types/             ← Shared TypeScript types
│       └── index.ts
│
├── tests/                  ← Vitest unit tests
│   ├── protocol.test.ts    ← 7 tests
│   ├── crypto.test.ts     ← 8 tests
│   └── client.test.ts      ← 6 tests
│
└── examples/
    ├── basic.ts           ← SDK usage example
    ├── crypto.ts          ← Offline encryption example
    └── tokens.ts          ← Token management example
```

## Key Packages

| Package | Purpose |
|---------|---------|
| `@noble/ciphers` | AES-GCM implementation |
| `@noble/hashes` | SHA-256, HMAC for HKDF |

## Important Notes

### AAD (Additional Authenticated Data) Support

The JS SDK **DOES** support AAD (Additional Authenticated Data) in encryption. Pass AAD as an option to `encrypt()` and provide the same AAD during `decrypt()`.

**Usage:**
```typescript
// Encrypt with AAD
const aad = new TextEncoder().encode('secret:my-api-key:v1');
const result = await encrypt(key, plaintext, { aad });

// Decrypt with same AAD — required for decryption to succeed
const decrypted = await decrypt(key, result.envelope, { aad });
```

**Important:** AAD must be provided during decryption if it was used during encryption. If AAD is omitted during decryption of an AAD-encrypted ciphertext, authentication will fail.

**AAD Format:** Use the format `secret:{secret_id}:v{version}` to match the SHARD protocol expectation.

```typescript
// Build AAD for SHARD secret binding
const secretId = 'my-api-key';
const version = 3;
const aad = new TextEncoder().encode(`secret:${secretId}:v${version}`);
```

**Security Note:** AAD cryptographically binds the ciphertext to a specific resource identity. Without the correct AAD, decryption will fail even with the correct key.

### Magic Bytes

The magic is `"SHARDENV"` (8 bytes: `0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56`).

The `SHARD_MAGIC` constant in `src/protocol/constants.ts` was previously missing the `0x44` ('D') byte. This was fixed:
```typescript
export const SHARD_MAGIC = new Uint8Array([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56]);
```

### Nonce Generation

Uses `globalThis.crypto.getRandomValues()` which is available in:
- Node.js 18+
- Modern browsers
- Deno

```typescript
export function generateNonce(length: number): Uint8Array {
  if (length < 12 || length > 32) {
    throw new Error(`crypto: nonce length must be between 12 and 32, got ${length}`);
  }
  const nonce = new Uint8Array(length);
  globalThis.crypto.getRandomValues(nonce);
  return nonce;
}
```

### KeyRing Derivation

HKDF-SHA256 is used for key derivation:

```typescript
static async derive(masterKey: Uint8Array, context: string, version = 1): Promise<KeyRing> {
  const { hmac } = await import('@noble/hashes/hmac');
  const { sha256 } = await import('@noble/hashes/sha256');
  
  // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
  const prk = hmac(sha256, salt, masterKey);
  
  // HKDF-Expand: OKM = HMAC-SHA256(PRK, info || 0x01)
  const infoWithCounter = new Uint8Array(info.length + 1);
  infoWithCounter.set(info, 0);
  infoWithCounter[info.length] = 0x01;
  const key = hmac(sha256, prk, infoWithCounter);
  
  // ...
}
```

## Adding New Crypto Methods

### 1. Add AlgorithmID to constants.ts

```typescript
export enum AlgorithmID {
  AES_256_GCM = 0x0001,
  XCHACHA20_POLY1305 = 0x0002,
  AES_256_KEYWRAP = 0x0003,
  // Add new algorithm
  NEW_ALGORITHM = 0x0004,
}
```

### 2. Add AlgorithmSpec to ALGORITHMS registry

```typescript
export const ALGORITHMS: Record<AlgorithmID, AlgorithmSpec> = {
  [AlgorithmID.AES_256_GCM]: { /* ... */ },
  // Add new algorithm
  [AlgorithmID.NEW_ALGORITHM]: {
    id: AlgorithmID.NEW_ALGORITHM,
    name: 'NEW-ALGORITHM',
    nonceSize: 12,
    tagSize: 16,
    isAEAD: true,
    isAvailable: true,
  },
};
```

### 3. Implement encryption in encrypt.ts

```typescript
switch (algorithm) {
  case AlgorithmID.AES_256_GCM: {
    ciphertext = await encryptAESGCM(key, nonce, plaintext, aad);
    break;
  }
  // Add new algorithm
  case AlgorithmID.NEW_ALGORITHM: {
    ciphertext = await encryptNewAlgo(key, nonce, plaintext, aad);
    break;
  }
  default:
    throw new Error(`crypto: algorithm 0x${algorithm.toString(16)} not implemented`);
}
```

### 4. Add tests

```typescript
it('roundtrips NEW algorithm', async () => {
  const plaintext = new TextEncoder().encode('hello');
  const result = await encrypt(testKey, plaintext, { algorithm: AlgorithmID.NEW_ALGORITHM });
  const decrypted = await decrypt(testKey, result.envelope);
  expect(new TextDecoder().decode(decrypted.plaintext)).toBe('hello');
});
```

## Building and Testing

```bash
cd packages/shard-sdk-js

# Install dependencies
npm install

# Type check
npm run build

# Run tests
npm test

# Watch mode
npm run test:watch
```

## Test Results (Current)

All 46 tests pass:
- `tests/protocol.test.ts` — 7 tests (envelope parse/serialize)
- `tests/crypto.test.ts` — 33 tests (encrypt/decrypt roundtrip, keyring, XChaCha20, KeyWrap, AAD)
- `tests/client.test.ts` — 6 tests (HTTP client, retry, error handling)

## Adding New API Endpoints

### 1. Add types in src/types/index.ts

```typescript
export interface NewResource {
  id: string;
  name: string;
  createdAt: string;
}
```

### 2. Create domain client

```typescript
// src/api/newresource.ts
import { Client } from './client.js';

export class NewResourceClient {
  constructor(private client: Client) {}

  async list(): Promise<NewResource[]> {
    return this.client.GET<NewResource[]>('/v1/new-resources');
  }
}
```

### 3. Export from api/index.ts

```typescript
export { NewResourceClient } from './newresource.js';
```

### 4. Add to main SDK

```typescript
// src/index.ts
import { NewResourceClient } from './api/index.js';

export class ShardSDK {
  public readonly newResources: NewResourceClient;
  
  constructor(config: SDKConfig) {
    this.newResources = new NewResourceClient(this.client);
    // ...
  }
}
```

## Cross-Language Considerations

When implementing features that span Go and JS:

1. Define wire format first (binary protocol)
2. Implement Go version as authoritative
3. Port to JS using equivalent libraries
4. Use same test vectors for verification
5. Document format in `crypto/spec/`

## Deferred Work

- **XChaCha20-Poly1305** — ✅ Implemented (2026-03-20)
- **KeyWrap** — ⚠️ Implemented (experimental - Go SDK authoritative for production)
- **Streaming encryption** — Not implemented
- **Detached metadata** — Not designed
- **Service account tokens** — Not implemented

## Environment Requirements

- Node.js 18+ or modern browsers
- `@noble/ciphers` and `@noble/hashes` (installed via npm)
- npm 11.x

## APIError Handling

```typescript
import { APIResponseError } from './api/client.js';

try {
  await sdk.secrets.reveal(orgId, secretId);
} catch (err) {
  if (err instanceof APIResponseError) {
    console.log(`${err.statusCode}: ${err.code} - ${err.message}`);
  }
}
```
