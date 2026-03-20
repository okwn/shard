# SHARD Go SDK

A first-party Go SDK for the SHARD secrets management platform.

## Installation

```bash
go get github.com/shardhq/shard-sdk-go
```

## Overview

The SDK is organized into two layers:

### High-Level SDK Client

Use the [`shard.SDK`][] type for a batteries-included API client with authentication, secrets management, token management, and audit logs.

```go
sdk, err := shard.New(&shard.Config{
    APIKey:         os.Getenv("SHARD_API_KEY"),
    OrganizationID:  os.Getenv("SHARD_ORG_ID"),
    ProjectID:       "my-project",
    Environment:     "production",
})
defer sdk.Close()
```

### Low-Level Crypto and Protocol

Use the [`shard-sdk-go/crypto`][] package to encrypt and decrypt data using the SHARD envelope format without making API calls. Use [`shard-sdk-go/protocol`][] for the raw protocol types.

```go
// Encrypt
envelope, err := crypto.Encrypt(key, []byte("secret-value"), &crypto.EncryptOptions{
    KeyVersion: 1,
    AAD:        []byte("secret:my-project:production:db-password"),
})

// Decrypt
plaintext, keyVersion, err := crypto.Decrypt(key, envelope, nil)
```

## Quick Start

### 1. Create a Client

```go
import "github.com/shardhq/shard-sdk-go"

sdk, err := shard.New(&shard.Config{
    APIKey:         "your-api-key",
    OrganizationID: "org-1a2b3c",
    ProjectID:      "backend",
    Environment:    "production",
})
if err != nil {
    log.Fatal(err)
}
defer sdk.Close()
```

### 2. List Secrets

```go
ctx := context.Background()

secrets, _, err := sdk.Secrets.List(ctx, &secrets.ListOptions{
    ProjectID:   "backend",
    Environment: "production",
})
if err != nil {
    log.Fatal(err)
}

for _, s := range secrets {
    fmt.Printf("%s (versions: %d)\n", s.Key, s.Versions)
}
```

### 3. Create a Secret

```go
_, err := sdk.Secrets.Create(ctx, &secrets.CreateOptions{
    Key:         "DATABASE_URL",
    Value:       "postgres://user:password@host:5432/mydb",
    ProjectID:   "backend",
    Environment: "production",
})
if err != nil {
    log.Fatal(err)
}
```

### 4. Reveal a Secret

```go
revealed, err := sdk.Secrets.Reveal(ctx, "secret-id", nil)
if err != nil {
    log.Fatal(err)
}
fmt.Println(string(revealed.Value)) // plaintext secret value
```

### 5. Rotate a Secret

```go
err = sdk.Secrets.Rotate(ctx, "secret-id", &secrets.RotateOptions{
    Value: "new-secret-value",
})
if err != nil {
    log.Fatal(err)
}
```

### 6. Manage Tokens

```go
// Create a service token
token, err := sdk.Tokens.CreateServiceToken(ctx, &tokens.CreateServiceTokenOptions{
    Name:        "ci-pipeline",
    Role:        "secret-reader",
    OrgID:       "org-1a2b3c",
    ExpiresAt:   "2026-12-31T23:59:59Z",
})
fmt.Println("Token:", token.Token) // only shown once — store it!

// List tokens
allTokens, err := sdk.Tokens.ListServiceTokens(ctx, "org-1a2b3c", nil)
```

### 7. Query Audit Logs

```go
entries, _, err := sdk.Audit.List(ctx, &audit.ListOptions{
    OrgID:   "org-1a2b3c",
    Action:  "secret.reveal",
    Since:   time.Now().Add(-24 * time.Hour),
})
```

## Package Layout

```
shard-sdk-go/
├── doc.go              # Package-level documentation
├── sdk.go              # SDK client constructor and entry point
│
├── protocol/           # Low-level protocol and crypto primitives
│   ├── protocol.go     # Method IDs and version constants
│   ├── envelope.go     # Envelope parse/serialize/encrypt/decrypt
│   ├── methods.go      # Method metadata
│   └── internal/crypto/ # Wraps core SHARD crypto library
│
├── crypto/             # High-level crypto helpers
│   ├── crypto.go       # Encrypt, Decrypt, Parse, MethodInfo
│   └── keyring.go     # Key version management
│
├── client/             # HTTP transport layer
│   └── client.go       # Request builder, retry logic, error parsing
│
├── organizations/      # Organizations API
├── projects/           # Projects API
├── environments/       # Environments API
├── secrets/           # Secrets management API
├── tokens/            # Token management API
└── audit/             # Audit log API
```

## Crypto Layer

The crypto layer operates entirely offline. Secrets are encrypted using the SHARD envelope format before being sent to the API.

### Encrypting and Decrypting Data

```go
import "github.com/shardhq/shard-sdk-go/crypto"

// 32-byte key (use a key ring for key rotation)
key := []byte("your-32-byte-master-key-here!!")

// Encrypt
envelope, err := crypto.Encrypt(key, []byte("my-secret"), &crypto.EncryptOptions{
    KeyVersion:  1,
    AAD:         []byte("resource:my-app:production:api-key"),
    Method:      crypto.AES256GCM, // default
})

// Decrypt
plaintext, keyVersion, err := crypto.Decrypt(key, envelope, nil)
```

### Key Versioning with KeyRing

```go
ring := crypto.NewKeyRing()
ring.Add(1, []byte("key-version-1-data................")) // 32 bytes
ring.Add(2, []byte("key-version-2-data................")) // 32 bytes

// Decrypt — look up the right key by version
plaintext, keyVersion, err := crypto.Decrypt(ring.Get(keyVersion), envelope, nil)
```

### Deriving Keys from a Master Key

```go
// Derive a per-org key deterministically from a master key
orgKey := crypto.DeriveKey([]byte(masterKey), "org-uuid", 1)
```

### Method Selection

```go
// AES-256-GCM (default) — hardware-accelerated, fastest for most workloads
crypto.AES256GCM

// XChaCha20-Poly1305 — software-only, constant-time, better for constrained environments
crypto.XChaCha20Poly1305

// AES-256-KeyWrap — deterministic key wrapping (no nonce), for DEK management
crypto.AES256KeyWrap
```

## Protocol Layer

The protocol layer provides direct access to the SHARD envelope format:

```go
import "github.com/shardhq/shard-sdk-go/protocol"

// Parse an envelope
env, err := protocol.Parse(envelopeBytes)
fmt.Printf("Method: %s, KeyVersion: %d\n", env.Method, env.KeyVersion)

// Serialize an envelope
bytes, err := env.Bytes()

// Get method metadata
name, nonceSize, tagSize, _ := protocol.MethodInfo(protocol.MethodAES256GCM)
```

## Error Handling

All API methods return typed errors:

```go
import "github.com/shardhq/shard-sdk-go/client"

// API errors
if apiErr, ok := err.(*client.APIError); ok {
    fmt.Printf("SHARD API error (HTTP %d): %s — %s\n",
        apiErr.StatusCode, apiErr.Code, apiErr.Message)
}

// Protocol errors
if perr, ok := err.(*protocol.Error); ok {
    fmt.Printf("Protocol error: %s\n", perr.Message)
}
```

## Environment Variables

The SDK automatically reads these environment variables:

| Variable | Used By | Description |
|----------|---------|-------------|
| `SHARD_API_KEY` | `shard.New` | Bearer token for authentication |
| `SHARD_ORG_ID` | `shard.New` | Default organization ID |
| `SHARD_PROJECT_ID` | `shard.New` | Default project ID |
| `SHARD_ENVIRONMENT` | `shard.New` | Default environment name |
| `SHARD_BASE_URL` | `shard.New` | API base URL (default: `https://api.shard.security/v1`) |

## Testing

```bash
go test ./...
```

## Multi-Tenant Usage

Use `WithOrgID` to operate across organizations without creating multiple clients:

```go
sdk, _ := shard.New(&shard.Config{APIKey: "..."})

for _, org := range orgs {
    orgSDK := sdk.WithOrgID(org.ID)
    secrets, _ := orgSDK.Secrets.List(ctx, nil)
    // ...
}
```

## Thread Safety

The `SDK` client and all sub-clients (`Secrets`, `Tokens`, etc.) are safe for concurrent use. The underlying HTTP client manages its own connection pool.

## Supported Go Versions

Requires Go 1.23 or later.

## License

Proprietary — Shard Security, Inc.
