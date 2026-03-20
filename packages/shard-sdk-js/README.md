# SHARD JavaScript/TypeScript SDK

Official TypeScript SDK for the SHARD secrets management platform.

## Installation

```bash
npm install @shardhq/sdk-js
```

## Requirements

- Node.js 18+ or modern browsers (Chrome 90+, Firefox 90+, Safari 15+, Edge 90+)
- Web Crypto API (available in Node.js 18+ and all modern browsers)

## Quick Start

```typescript
import { createSDK } from '@shardhq/sdk-js';

const sdk = createSDK({
  apiKey: process.env.SHARD_API_KEY,
  orgId: process.env.SHARD_ORG_ID,
  baseURL: 'https://api.shard.security',
});

// List organizations
const orgs = await sdk.organizations.list();

// Switch organization context
sdk.withOrgId(orgs[0].id);

// List projects
const projects = await sdk.projects.list(orgs[0].id);

// Create a secret
const secret = await sdk.secrets.create(orgs[0].id, {
  name: 'DATABASE_URL',
  value: 'postgres://...',
  environmentId: 'env-xxx',
});

// Reveal a secret
const revealed = await sdk.secrets.reveal(orgs[0].id, secret.id);
console.log(revealed.value);

// Rotate a secret
await sdk.secrets.rotate(orgs[0].id, secret.id, {
  value: 'postgres://new-connection-string',
});
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SHARD_API_KEY` | Your SHARD API key |
| `SHARD_ORG_ID` | Default organization ID |
| `SHARD_BASE_URL` | API base URL (default: `https://api.shard.security`) |

## Offline Encryption

You can use the SDK's cryptographic primitives without a backend:

```typescript
import { encrypt, decrypt, KeyRing } from '@shardhq/sdk-js';

const masterKey = crypto.getRandomValues(new Uint8Array(32));
const ring = await KeyRing.derive(masterKey, 'my-app-v1');

const secret = new TextEncoder().encode('super-secret-password');
const result = await encrypt(ring.getActiveKey()!, secret);

const decrypted = await decrypt(ring.getActiveKey()!, result.envelope);
console.log(new TextDecoder().decode(decrypted.plaintext));
```

## Additional Authenticated Data (AAD)

The SDK supports AAD for cryptographically binding ciphertext to resource identity:

```typescript
import { encrypt, decrypt } from '@shardhq/sdk-js';

// Encrypt with AAD binding secret to specific version
const aad = new TextEncoder().encode('secret:my-api-key:v1');
const result = await encrypt(key, plaintext, { aad });

// Decrypt with same AAD — required for success
const decrypted = await decrypt(key, result.envelope, { aad });
```

**Important:** If AAD was used during encryption, the same AAD must be provided during decryption. Without matching AAD, decryption fails with an authentication error.

See [AAD Protocol Specification](../../crypto/spec/aad.md) for full documentation.

## Package Structure

```
@shardhq/sdk-js
├── index.js         # Main SDK entry point
├── protocol/        # Low-level protocol (envelope format, method IDs)
├── crypto/          # Cryptographic primitives (AES-GCM, XChaCha20, KeyRing)
├── api/             # HTTP transport and resource clients
└── types/           # TypeScript type definitions
```

## Supported Algorithms

| Algorithm | ID | Nonce | Tag | AAD | Status |
|-----------|-----|-------|-----|-----|--------|
| AES-256-GCM | 0x0001 | 12 bytes | 16 bytes | ✅ | **Fully Implemented** |
| XChaCha20-Poly1305 | 0x0002 | 24 bytes | 16 bytes | ✅ | **Fully Implemented** |
| AES-256-KeyWrap | 0x0003 | N/A | 8 bytes | ❌ | **⚠️ Experimental** |

### Algorithm Notes

- **AES-256-GCM**: Default algorithm. Uses `@noble/ciphers/aes` for cross-runtime compatibility.
- **XChaCha20-Poly1305**: Software-only encryption, constant-time. Uses `@noble/ciphers/chacha`.
- **AES-256-KeyWrap**: Deterministic key wrapping per NIST SP 800-38F. Uses pure JS `@noble/ciphers/aes`. Marked experimental because it lacks native WebCrypto acceleration. **Go SDK is authoritative for production KeyWrap use cases.**

## Runtime Compatibility

### Cryptographic Method Support

| Environment | AES-GCM | XChaCha20 | KeyWrap | Notes |
|------------|---------|-----------|---------|-------|
| Node.js 18+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Node.js 19+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Node.js 20+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Chrome 90+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Firefox 90+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Safari 15+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Edge 90+ | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| Deno | ✅ Full | ✅ Full | ⚠️ Experimental | Pure JS via `@noble/ciphers` |
| React Native | ✅ Full | ✅ Full | ⚠️ Experimental | Requires `react-native-get-random-values` polyfill |

### KeyWrap Note

AES-256-KeyWrap (`AlgorithmID 0x0003`) is marked experimental in the JS SDK. For production key wrapping workflows, use the Go SDK (`packages/shard-sdk-go/`) which is the authoritative implementation.

### Browser Limitations

- **Web Workers**: Fully supported
- **Service Workers**: Fully supported
- **CSP**: Must allow `unsafe-inline` or use SubtleCrypto properly
- **SharedArrayBuffer**: May require `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy` headers for some features

## API Reference

### Organizations

```typescript
await sdk.organizations.list();
await sdk.organizations.get(orgId);
```

### Projects

```typescript
await sdk.projects.list(orgId);
await sdk.projects.get(orgId, projectId);
```

### Environments

```typescript
await sdk.environments.list(orgId, projectId);
```

### Secrets

```typescript
await sdk.secrets.create(orgId, { name, value, environmentId, aad? });
await sdk.secrets.list(orgId, { environmentId, limit?, cursor? });
await sdk.secrets.reveal(orgId, secretId, version?);
await sdk.secrets.rotate(orgId, secretId, { value, aad? });
await sdk.secrets.delete(orgId, secretId);
await sdk.secrets.listVersions(orgId, secretId);
```

### Tokens

```typescript
await sdk.tokens.createServiceToken(orgId, { name, expiresAt? });
await sdk.tokens.listServiceTokens(orgId);
await sdk.tokens.list(orgId);
await sdk.tokens.revoke(orgId, tokenId);
```

### Audit

```typescript
await sdk.audit.list(orgId, { limit?, cursor?, actorId?, action?, resourceType?, resourceId? });
```

## License

Proprietary — All rights reserved.
