# SHARD Go SDK Agent Guide

This guide is for any coding agent developing the SHARD Go SDK (`packages/shard-sdk-go/`).

## Overview

The SHARD Go SDK provides a typed Go client for the SHARD Vault API. It handles authentication, request retry, resource management, and cryptographic operations.

## Directory Structure

```
packages/shard-sdk-go/
├── AGENT_GUIDE.md           ← This file
├── go.mod                   ← Module: github.com/shardhq/shard-sdk-go
├── doc.go                   ← Package-level documentation
├── README.md                ← User-facing README
├── sdk.go                   ← Main SDK entry point
├── sdk_test.go              ← SDK constructor tests
│
├── protocol/                ← Low-level protocol
│   ├── doc.go
│   ├── protocol.go           ← MethodID constants, protocol types
│   ├── envelope.go          ← Envelope parsing/serialization
│   ├── methods.go           ← RegisteredMethods()
│   └── internal/crypto/
│       └── util.go          ← Wraps shard-mvp/crypto
│
├── crypto/                  ← High-level crypto API
│   ├── doc.go
│   ├── crypto.go            ← Encrypt, Decrypt, Parse, etc.
│   ├── keyring.go           ← KeyRing for key management
│   └── crypto_test.go       ← Crypto roundtrip tests
│
├── client/                  ← HTTP transport
│   ├── doc.go
│   ├── client.go             ← HTTP client with retry
│   └── client_test.go
│
├── organizations/            ← Organizations API client
│   └── organizations.go
│
├── projects/               ← Projects API client
│   └── projects.go
│
├── environments/            ← Environments API client
│   └── environments.go
│
├── secrets/               ← Secrets CRUD + reveal + rotate
│   └── secrets.go
│
├── tokens/                ← Token management
│   └── tokens.go
│
├── audit/                  ← Audit log queries
│   └── audit.go
│
└── _examples/
    ├── basic/main.go
    ├── crypto/main.go
    └── tokens/main.go
```

## Key Design Decisions

### SDK Construction Pattern

```go
// Create with options
sdk := shard.New(shard.WithOrgID(orgID), shard.WithProjectID(projectID))

// Or use functional options
sdk := shard.New(
    shard.WithAPIKey("sk_..."),
    shard.WithBaseURL("https://api.shard.security"),
)
```

### OrgID Propagation

When `WithOrgID()` is set, all domain clients automatically include the org header:

```go
type ShardSDK struct {
    client *http.Client
    orgID  string
    // domain clients...
}

func (s *ShardSDK) withOrgID(orgID string) {
    s.orgID = orgID
    s.secrets.orgID = orgID
    s.tokens.orgID = orgID
    // etc.
}
```

### Protocol Layer

The `protocol/` subdirectory wraps `shard-protocol` with `shard-mvp/crypto` for the authoritative crypto implementation:

```go
// protocol/internal/crypto/util.go
import shardcrypto "github.com/shardhq/shard-mvp/crypto"

// Encrypt uses the authoritative Go crypto library
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
    // ...
}
```

### Envelope Format

The SDK uses the SHARD envelope format for wire encoding:

```
Offset  Size  Field          Type
-----  ----  -----          ----
  0      8   Magic         "SHARDENV"
  8      1   Version       1
  9      2   Algorithm ID  0x0001
 11      4   Key Version   caller-supplied
 15      2   Nonce Length  12
 17     12   Nonce         GCM nonce
 29     ...  Ciphertext    encrypted + tag
```

## Adding New SDK Methods

### 1. Add to the appropriate domain client

```go
// packages/shard-sdk-go/secrets/secrets.go
func (s *SecretsClient) NewMethod(ctx context.Context, id string, req Request) (*Response, error) {
    // Use s.client.DoRequest()
    // Include s.orgID in request
}
```

### 2. Update the main SDK

```go
// sdk.go
type ShardSDK struct {
    secrets *SecretsClient
    // Add new client...
}

func (s *ShardSDK) NewFeature() *NewFeatureClient {
    return &NewFeatureClient{client: s.client, orgID: s.orgID}
}
```

### 3. Export from main package

```go
// sdk.go
func New(opts ...Option) *ShardSDK { ... }
```

## HTTP Client Pattern

```go
// client/client.go
type Client struct {
    baseURL   string
    apiKey    string
    orgID     string
    timeout   time.Duration
    retryMax  int
}

func (c *Client) DoRequest(ctx context.Context, method, path string, body interface{}) (*Response, error) {
    // Build URL
    // Add auth headers: Authorization: Bearer <apiKey>
    // Add org header: X-Shard-Org-ID: <orgID>
    // Marshal JSON body
    // HTTP request with retry
    // Unmarshal response
    // Return or error
}
```

## Cryptographic Operations

### High-Level API

```go
import "github.com/shardhq/shard-sdk-go/crypto"

// Encrypt a secret
result, err := crypto.Encrypt(key, plaintext, &crypto.EncryptOptions{
    KeyVersion: 1,
    AAD: []byte("secret:sec_123:v1"),
})

// Decrypt a secret
result, err := crypto.Decrypt(key, envelope)

// Use KeyRing for key management
ring, err := crypto.KeyRing.Derive(masterKey, context, version)
```

### Protocol-Level API

```go
import "github.com/shardhq/shard-sdk-go/protocol"

// Parse envelope header
header, err := protocol.ParseHeader(envelopeBytes)
fmt.Printf("Algorithm: %d, KeyVersion: %d\n", header.Algorithm, header.KeyVersion)

// Parse full envelope
env, err := protocol.Parse(envelopeBytes)
plaintext, err := protocol.Decrypt(key, env)

// Serialize envelope
env := &protocol.Envelope{
    Version:    1,
    Method:     protocol.AES_256_GCM,
    KeyVersion: 1,
    Nonce:      nonce,
    Ciphertext: ciphertext,
}
bytes, err := env.Bytes()
```

## Error Handling

```go
// API errors
_, err := client.GetSecret(ctx, id)
if err != nil {
    var apiErr *APIError
    if errors.As(err, &apiErr) {
        fmt.Printf("API error: %s - %s\n", apiErr.Code, apiErr.Message)
    }
}

// Crypto errors
_, err = crypto.Decrypt(key, envelope)
if err != nil {
    var protoErr *ProtocolError
    if errors.As(err, &protoErr) {
        fmt.Printf("Protocol error: %s\n", protoErr.Code)
    }
}
```

## Testing

```bash
cd packages/shard-sdk-go
go test -v ./...
```

Tests exist for:
- `sdk_test.go` — SDK construction and configuration
- `crypto/crypto_test.go` — Encrypt/decrypt roundtrip
- `client/client_test.go` — HTTP transport

## Deferred Work

- Support for XChaCha20-Poly1305 in protocol layer
- AAD in high-level crypto API (currently only low-level)
- Streaming encryption support
- Key rotation helpers
- Service account impersonation

## Cross-Language Considerations

When adding crypto features:

1. Define wire format in `crypto/spec/`
2. Implement in Go `crypto/` library
3. Port to JS SDK using `@noble/ciphers`
4. Add test vectors in `crypto/test-vectors/`
5. Document in both SDK READMEs

## Important Notes

- The SDK does NOT include a full HTTP server — it is a client library
- The SDK delegates crypto to `shard-mvp/crypto` (authoritative Go crypto)
- The SDK does NOT implement server-side envelope parsing — that lives in `shard-protocol`
- AAD is supported in Go SDK but NOT yet in JS SDK

## Environment

Go is NOT available in this environment. All Go code must be written but cannot be tested. Node.js 24.11.1 is available for JS SDK testing.
