# Packages

Shared libraries, protocol specifications, and SDKs for the SHARD platform.

## Four-layer design

```
SHARD Platform
│
├── crypto/                       # Standalone cryptographic library
│   └── Go                         # github.com/shardhq/shard-mvp/crypto
│       ├── methods/aesgcm/         # AES-256-GCM (ID: 0x0001)
│       ├── methods/xchacha20poly1305/  # XChaCha20-Poly1305 (ID: 0x0002)
│       ├── methods/keywrap/        # AES-KeyWrap (ID: 0x0003)
│       └── methods/envelope/        # V1 binary envelope format
│
├── SHARD Protocol          # Versioned encryption envelope specification
│   └── packages/shard-protocol/   (Go, imports crypto/)
│
├── SHARD SDKs              # Language-specific implementations
│   ├── packages/shard-sdk-go/    (Go)
│   └── packages/shard-sdk-js/    (TypeScript / JavaScript)
│
└── SHARD Vault             # Secrets management product
    └── shard-mvp/         # Runnable MVP
```

### SHARD Crypto (`crypto/`)

Authoritative cryptographic library. No external dependencies (Go stdlib only). All other SHARD components import from here.

See `crypto/README.md` for full documentation.

### SHARD Protocol (`packages/shard-protocol/`)

Standalone encryption envelope specification and reference implementations. Imports `crypto/` for AES-256-GCM. No vault required.

| Language | Location |
|----------|---------|
| Go | `packages/shard-protocol/` |

Spec: `packages/shard-protocol/spec/V1.md`

### SHARD SDKs

Language-specific SDKs that expose both the **protocol layer** (standalone encryption) and the **vault layer** (full secrets management API).

| Package | Language | Install |
|---------|----------|---------|
| `shard-sdk-go` | Go | `go get github.com/shardhq/shard-mvp/packages/shard-sdk-go` |
| `@shardhq/sdk` | TypeScript / JavaScript | `npm install @shardhq/sdk` |

See `docs/sdk-overview.md` for the full SDK documentation.

## Guiding principles

### Protocol independence

SHARD Protocol is **independent of SHARD Vault**. You can use the protocol package in any Go application to encrypt data using the SHARD envelope format without running or calling SHARD Vault. This is a deliberate design choice.

```
Any Go/JS app ──(SHARD Protocol)──> Encrypted blobs
                                         │
                          SHARD Vault can store/manage them
                          but is not required to decrypt them
```

### Vault couples to protocol

SHARD Vault uses SHARD Protocol as its encryption substrate. All secret values are encrypted using the SHARD Protocol V1 envelope format before being stored. This means:

- Vault-managed secrets are portable to any SHARD Protocol implementation
- The protocol layer is stable and well-specified; vault features can evolve independently

### SDK design

SDKs expose clean interfaces. The protocol layer has no external dependencies (Go stdlib only for `shard-protocol`; `crypto.subtle` for JS). The vault layer uses HTTP and JSON — no generated code, no RPC framework, no tightly coupled transport.

## Package structure

```
packages/
├── shard-protocol/         # SHARD Protocol V1 — encryption envelope spec + Go impl
│   ├── README.md
│   ├── protocol.go         # Reference Go implementation
│   ├── protocol_test.go
│   ├── internal/           # Algorithm implementations (AES-GCM)
│   └── spec/               # Protocol specification documents
│
├── shard-sdk-go/          # SHARD SDK for Go
│   ├── README.md
│   ├── go.mod
│   ├── protocol/          # Re-exports shard-protocol for convenience
│   └── vault/             # SHARD Vault API client
│       ├── client.go
│       ├── secrets/
│       ├── tokens/
│       ├── audit/
│       └── orgs/
│
└── shard-sdk-js/          # SHARD SDK for TypeScript / JavaScript
    ├── README.md
    ├── package.json
    ├── tsconfig.json
    └── src/
        ├── index.ts       # Main entry point (protocol + vault)
        ├── protocol/      # SHARD Protocol V1 implementation (Web Crypto)
        └── vault/         # SHARD Vault API client
```

## Versioning

| Component | Version | Notes |
|-----------|---------|-------|
| SHARD Protocol V1 | Stable | Envelope format will not change; algorithm registrations are additive |
| shard-protocol (Go) | v0.1.0 | Matches Protocol V1 |
| shard-sdk-go | v0.1.0 | Protocol + Vault API client |
| @shardhq/sdk | v0.1.0 | Protocol + Vault API client |

Protocol versions and SDK versions are tracked independently. A new SDK version does not require a new protocol version.

## Adding new SDKs

To add a new language SDK (e.g., `shard-sdk-python`):

1. Create `packages/shard-sdk-python/`
2. Implement the SHARD Protocol V1 envelope format in the target language
3. Implement the Vault HTTP API client
4. Document the implementation against `packages/shard-protocol/spec/V1.md`
5. Add an entry in `docs/sdk-overview.md`

Cross-language ciphertext compatibility is verified by ensuring all SDK implementations pass the same roundtrip test vectors defined in the protocol specification.
