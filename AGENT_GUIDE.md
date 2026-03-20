# SHARD Agent Guide

This is the top-level guide for any coding agent continuing SHARD development.

## What Is SHARD?

SHARD is a multi-layered team secrets management platform with four deliverables:

1. **SHARD Vault** (`shard-mvp/`) — Runable Go + React + PostgreSQL + Redis MVP
2. **SHARD Protocol** (`packages/shard-protocol/` and `crypto/`) — Versioned, algorithm-agnostic encryption envelope specification
3. **SHARD Crypto** (`crypto/`) — Standalone cryptographic library (authoritative, at repository root)
4. **SHARD SDKs** (`packages/shard-sdk-go/`, `packages/shard-sdk-js/`) — First-party SDKs in Go and TypeScript

## Repository Structure

```
SHARD/
├── AGENT_GUIDE.md          ← You are here
├── TASKS.md                ← Outstanding tasks
├── KNOWN_GAPS.md           ← Known issues and deferred work
│
├── crypto/                 ← Authoritative cryptographic library (Go)
│   ├── AGENT_GUIDE.md      ← Crypto development guide
│   ├── crypto.go           ← Core interfaces (Method, Encrypter, SealerUnsealer, etc.)
│   ├── methods/            ← Algorithm implementations
│   │   ├── aesgcm/         ← AES-256-GCM
│   │   ├── xchacha20poly1305/  ← XChaCha20-Poly1305
│   │   ├── keywrap/        ← AES-256-KeyWrap
│   │   └── envelope/       ← SHARD envelope format
│   ├── spec/               ← Protocol specifications
│   └── test-vectors/       ← Test vectors
│
├── packages/
│   ├── shard-protocol/     ← Protocol definitions (Go)
│   │   └── AGENT_GUIDE.md
│   ├── shard-sdk-go/        ← Go SDK
│   │   └── AGENT_GUIDE.md
│   └── shard-sdk-js/        ← JavaScript/TypeScript SDK
│       └── AGENT_GUIDE.md
│
└── shard-mvp/              ← Backend + Frontend MVP
    ├── README.md
    └── CONTINUATION.md      ← Detailed MVP development notes
```

## Key Rules

### Never Do These Things

1. **Never log secret values, tokens, keys, or passwords.**
2. **Never commit real credentials** (keys, database URLs, passwords).
3. **Never store plaintext secrets** in DB or logs.
4. **Never bypass RBAC checks.**
5. **Never disable linting rules** without explicit justification.

### Cryptographic Safety

- Go is NOT available in this environment — cannot run `go build`, `go test`, or `go mod tidy`.
- Node.js 24.11.1 and npm 11.6.2 ARE available.
- `crypto/` at repository root is the **authoritative** cryptographic library.
- Cryptographic methods must live in `crypto/methods/`, implement shared interfaces, expose metadata.
- Keep crypto implementations isolated from app/business logic.
- Do NOT leak secrets in logs or errors.

## SHARD Envelope Format

The SHARD envelope is a self-describing binary format for wire transmission:

```
Offset  Size  Field          Type      Description
-----  ----  -----          ----      -----------
  0      8   Magic         [8]byte   "SHARDENV" (0x5348415244454E56)
  8      1   Version        uint8     Always 1
  9      2   Algorithm ID  uint16     0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
 11      4   Key Version   uint32     Caller-supplied
 15      2   Nonce Length  uint16     Nonce size in bytes
 17      N   Nonce         [N]byte    Method-specific nonce
17+N     M   Ciphertext    [M]byte    AEAD output: encrypted data || auth tag
```

**Important:** The magic is `"SHARDENV"` (8 bytes: `0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56`).
The `"1"` suffix is the version byte at offset 8, NOT part of the magic.

## Envelope Format Bug (Fixed)

A critical bug was found and fixed in `crypto/methods/envelope/envelope.go`:

- **Bug:** `Encrypt` stored `nonce || ciphertext || tag` (from `AEAD.Seal`), then `Decrypt` passed `nonce` AND `ciphertext` (which already had nonce prefix) separately — double-counting the nonce.
- **Fix:** `Encrypt` now strips nonce prefix before storing `Ciphertext = encrypted || tag`. `Decrypt` passes `ciphertext` (no nonce) and `nonce` separately.

Envelope sizes (verified):
- AES-GCM: `17 + 12 + plaintext_len + 16`
- XChaCha20: `17 + 24 + plaintext_len + 16`
- KeyWrap: `17 + 0 + key_len + 8`

## SDKs

### Go SDK (`packages/shard-sdk-go/`)
- Full-featured Go SDK wrapping the SHARD protocol
- Protocol layer delegates to `shard-mvp/crypto`
- Covers organizations, projects, environments, secrets, tokens, audit
- Examples in `_examples/`

### JS/TS SDK (`packages/shard-sdk-js/`)

- TypeScript SDK with `@noble/ciphers` for cryptographic operations
- Protocol layer in `src/protocol/`
- Crypto layer in `src/crypto/` (uses `@noble/ciphers`)
- **Implemented:** AES-256-GCM, XChaCha20-Poly1305 (fully), AES-256-KeyWrap (experimental)
- **AAD is supported** via noble/ciphers gcm with AAD parameter

## Important Protocol Constants

```go
// In crypto/methods/envelope/
HeaderPrefixSize = 17  // Fixed header size
MagicBytes = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}  // "SHARDENV"
Magic = int64(0x5348415244454E56)  // int64 representation of "SHARDENV"

// In packages/shard-protocol/
HeaderPrefixSize = 17
Magic = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}  // "SHARDENV"
```

**Note:** The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.

## Method IDs

| ID | Method | Nonce | Tag |
|----|--------|-------|-----|
| 0x0001 | AES-256-GCM | 12 | 16 |
| 0x0002 | XChaCha20-Poly1305 | 24 | 16 |
| 0x0003 | AES-256-KeyWrap | 0 | 8 |

## Deferred Work

See `KNOWN_GAPS.md` for full details. Key items:

- **AAD in JS SDK** — ✅ Implemented (noble/ciphers gcm supports AAD)
- **XChaCha20 in JS SDK** — ✅ Implemented (fully functional)
- **KeyWrap in JS SDK** — ⚠️ Implemented (experimental, Go SDK authoritative)
- **Rust SDK** — Not started
- **Python SDK** — Not started
- **KMS-backed key wrapping** — Deferred post-MVP
- **Multi-recipient encryption** — Deferred
- **Service token RBAC** — `rbac.Check` doesn't accept token role directly when `actor.UserID == ""`
- **Envelope format for secret storage** — MVP uses separate ciphertext/nonce columns

## Adding New Crypto Methods

1. Create `crypto/methods/<methodname>/aead.go`
2. Implement the shared `crypto` interfaces:
   - `Info() crypto.Info` — returns method metadata
   - `NewEncrypter(key []byte) (crypto.Encrypter, error)`
   - `NewDecrypter(key []byte) (crypto.Decrypter, error)`
   - `NewSealerUnsealer(key []byte) (crypto.SealerUnsealer, error)`
3. Call `registry.MustRegister(uint16(IDVal), method{})` in `init()` or `Register()`
4. Add test vectors in `crypto/test-vectors/<methodname>/vectors.json`
5. Update all SDKs to support the new method

## Cross-Language Compatibility

When adding features that span multiple SDKs:

1. **Define protocol constants first** in `crypto/spec/`
2. **Implement in Go crypto library** as authoritative
3. **Port to JS/TS SDK** using equivalent libraries:
   - `@noble/ciphers` for AES-GCM, XChaCha20
   - `@noble/hashes` for SHA-256, HMAC
4. **Add test vectors** in `crypto/test-vectors/` that both can verify
5. **Document the wire format** in spec files

## Running Tests

### JS/TS SDK
```bash
cd packages/shard-sdk-js
npm install
npm test    # vitest run
npm run build  # tsc
```

### Go (when available)
```bash
cd shard-mvp
go test -v ./backend/internal/...
```

## Environment Variables for Development

| Variable | Purpose |
|----------|---------|
| `SHARD_ENCRYPTION_KEY_B64` | Master encryption key (32 bytes base64) |
| `SHARD_JWT_SIGNING_KEY_B64` | JWT signing key |
| `SHARD_PASSWORD_PEPPER` | Argon2id pepper |
| `SHARD_DATABASE_URL` | PostgreSQL connection string |
| `SHARD_API_KEY` | SDK API key (JS SDK) |
| `SHARD_ORG_ID` | Default org for SDK |
| `SHARD_BASE_URL` | API base URL (default: `https://api.shard.security`) |

## Continue Reading

- [crypto/AGENT_GUIDE.md](crypto/AGENT_GUIDE.md) — Detailed crypto development guide
- [packages/shard-protocol/AGENT_GUIDE.md](packages/shard-protocol/AGENT_GUIDE.md)
- [packages/shard-sdk-go/AGENT_GUIDE.md](packages/shard-sdk-go/AGENT_GUIDE.md)
- [packages/shard-sdk-js/AGENT_GUIDE.md](packages/shard-sdk-js/AGENT_GUIDE.md)
- [shard-mvp/CONTINUATION.md](shard-mvp/CONTINUATION.md) — MVP-specific notes
- [TASKS.md](TASKS.md) — Outstanding tasks
- [KNOWN_GAPS.md](KNOWN_GAPS.md) — Known issues and deferred work
