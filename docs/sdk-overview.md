# SHARD SDK Overview

## The three SDK packages

SHARD provides three related but independent packages:

| Package | Purpose | Vault required? |
|---------|---------|----------------|
| `@shardhq/shard-mvp/packages/shard-protocol` | Encryption envelope format (Go only) | No |
| `@shardhq/shard-mvp/packages/shard-sdk-go` | Go SDK: protocol + vault client | No (protocol) / Yes (vault) |
| `@shardhq/shard-mvp/packages/shard-sdk-js` | TypeScript/JS SDK: protocol + vault client | No (protocol) / Yes (vault) |

## SHARD Protocol SDKs

Both language SDKs expose the SHARD Protocol encryption interface.

### Go

```go
import "github.com/shardhq/shard-mvp/packages/shard-protocol"

// Encrypt (standalone, no API call)
ciphertext, err := protocol.Encrypt(keyVersion, key, plaintext, aad)

// Decrypt (standalone, no API call)
plaintext, kv, err := protocol.Decrypt(key, ciphertext)
```

**Key features:**
- Pure Go, no external dependencies beyond standard library + `golang.org/x/crypto`
- Thread-safe global algorithm registry
- Full V1 envelope format implementation
- Includes AES-256-GCM by default; supports custom algorithm registration

### TypeScript / JavaScript

```typescript
import { encrypt, decrypt } from "@shardhq/sdk/protocol";

// Works in Node.js 18+ and modern browsers
const envelope = await encrypt(keyBytes, plaintext, { keyVersion: 1 });
const { plaintext, keyVersion } = await decrypt(keyBytes, envelope);
```

**Key features:**
- Uses `@noble/ciphers` for cross-runtime cryptographic operations
- Full V1 envelope format matching the Go implementation
- Pure TypeScript — ships type declarations
- Works in Node.js and modern browsers
- Supported algorithms: AES-256-GCM, XChaCha20-Poly1305

## SHARD Vault SDKs

Both language SDKs expose the full SHARD Vault REST API.

### Go

```go
import "github.com/shardhq/shard-mvp/packages/shard-sdk-go/vault"

client := vault.New("https://vault.example.com", vault.WithToken("shd_st_..."))

// Secrets
secrets, _ := client.Secrets.List(ctx, envID)
revealed, _ := client.Secrets.Reveal(ctx, secretID)
client.Secrets.Create(ctx, envID, vault.CreateSecretInput{Key: "KEY", Value: "..."})
client.Secrets.Rotate(ctx, secretID, "new-value")
client.Secrets.Delete(ctx, secretID)

// Service tokens
tokens, _ := client.Tokens.List(ctx, orgID)
created, _ := client.Tokens.Create(ctx, orgID, vault.CreateTokenInput{Name: "ci-deploy", Role: "developer"})
client.Tokens.Revoke(ctx, tokenID)

// Audit logs
events, _ := client.Audit.List(ctx, orgID, vault.WithLimit(50), vault.WithAction("secret.reveal"))
```

### TypeScript / JavaScript

```typescript
import { VaultClient } from "@shardhq/sdk/vault";

const vault = new VaultClient("https://vault.example.com", {
  token: "shd_st_...",
});

// Secrets
const secrets = await vault.secrets.list(environmentId);
const revealed = await vault.secrets.reveal(secretId);
await vault.secrets.create(environmentId, { key: "STRIPE_KEY", value: "sk_live_..." });
await vault.secrets.rotate(secretId, "new-value");
await vault.secrets.delete(secretId);

// Service tokens
const tokens = await vault.tokens.list(orgId);
const { token, plaintext_token } = await vault.tokens.create(orgId, { name: "ci-deploy", role: "developer" });
await vault.tokens.revoke(token.id);

// Audit logs
const events = await vault.audit.list(orgId, { limit: 50, action: "secret.reveal" });
```

## Installation

### Go

```bash
# Protocol only
go get github.com/shardhq/shard-mvp/packages/shard-protocol

# Full SDK (protocol + vault client)
go get github.com/shardhq/shard-mvp/packages/shard-sdk-go
```

### Node.js / TypeScript

```bash
npm install @shardhq/sdk
# or
yarn add @shardhq/sdk
# or
pnpm add @shardhq/sdk
```

## Package structure

```
packages/
├── shard-protocol/         # Go: standalone encryption spec + impl
│   ├── protocol.go          # Core encrypt/decrypt/parse
│   ├── protocol_test.go
│   └── spec/V1.md          # Protocol specification
│
├── shard-sdk-go/          # Go: vault client + protocol re-export
│   ├── protocol/          # Re-exports shard-protocol
│   ├── vault/              # API client
│   │   ├── client.go
│   │   ├── secrets/
│   │   ├── tokens/
│   │   ├── audit/
│   │   └── orgs/
│   └── go.mod
│
└── shard-sdk-js/          # TypeScript/JS: protocol + vault client
    ├── src/
    │   ├── index.ts       # Main SDK entry
    │   ├── protocol/      # Standalone encryption
    │   └── vault/        # API client
    ├── package.json
    └── tsconfig.json
```

## Error handling

### Go

```go
import "github.com/shardhq/shard-mvp/packages/shard-sdk-go/vault"

_, err := client.Secrets.Reveal(ctx, "sec_abc")
if err != nil {
    var apiErr *vault.APIError
    if errors.As(err, &apiErr) {
        log.Printf("API error: %s (%d)", apiErr.Code, apiErr.StatusCode)
    }
    if errors.Is(err, protocol.ErrDecryptionFailed) {
        log.Printf("ciphertext tampered")
    }
}
```

### TypeScript / JavaScript

```typescript
import { VaultAPIError } from "@shardhq/sdk/vault";

try {
  await vault.secrets.reveal(secretId);
} catch (err) {
  if (err instanceof VaultAPIError) {
    console.error(`API error: ${err.code} (${err.statusCode}): ${err.message}`);
  }
}
```

## Protocol-only vs. full SDK

| Use case | Recommended package |
|----------|---------------------|
| Encrypt local data fields without a vault | `@shardhq/sdk/protocol` (TS) or `shard-protocol` (Go) |
| Encrypt data fields with a SHARD-compatible format | Same as above |
| Manage secrets via SHARD Vault | `@shardhq/sdk/vault` (TS) or `shard-sdk-go/vault` (Go) |
| Build CI/CD secret injection | Full vault SDK |
| Build an integration with SHARD Vault | Full vault SDK |

## Security notes

- SDKs do **not** manage encryption keys. You must provision and store keys yourself.
- The TypeScript protocol implementation uses `@noble/ciphers` for cryptographic operations, which provides constant-time implementations.
- The Go protocol implementation uses the SHARD crypto library, which wraps `golang.org/x/crypto`.
- Service tokens (`shd_st_...`) in vault SDKs are long-lived machine credentials. Treat them like passwords.
- All vault API calls require HTTPS in production. The SDK validates TLS certificates by default.

## Versioning

SDK versions follow SHARD Protocol major versions. The SDK is independently versioned from SHARD Vault.

Current SHARD Protocol version: **V1**

The V1 envelope format is stable. New algorithm registrations (e.g., XChaCha20-Poly1305) do not require a protocol version change — they use the same V1 envelope structure with a different algorithm ID.

## SDK Parity

See [SDK Parity Matrix](sdk-parity-matrix.md) for detailed feature comparison between Go and JS SDKs.
