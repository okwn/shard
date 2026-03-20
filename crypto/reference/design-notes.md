# Design Notes

## Why a Separate Crypto Library?

SHARD's cryptographic operations span multiple contexts:
1. **The vault** — encrypts and decrypts secret values stored in PostgreSQL
2. **The protocol** — defines the binary envelope format for encrypted data
3. **SDKs** — Go and JavaScript clients that need to encrypt/decrypt using the same format

By extracting crypto into a standalone `crypto/` library:

- **Single implementation** — AES-GCM is implemented once, not three times
- **Auditability** — A security researcher can review one directory
- **No coupling** — Protocol and vault evolve independently
- **Testability** — Each method can be tested in isolation with KAT vectors

## Why EncrypterFromKey Over Encrypter Struct?

The `Encrypter` interface requires stateful nonce management:

```go
type Encrypter interface {
    Encrypt(plaintext, aad []byte) (ciphertext []byte, err error)
    Nonce() []byte
}
```

This is convenient for single operations but awkward for the SHARD pattern of one-shot encryption per secret. The stateless `EncrypterFromKey` is preferred:

```go
type EncrypterFromKey interface {
    EncryptFromKey(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error)
}
```

It matches how the envelope format works: nonce is returned alongside ciphertext and stored in the envelope header.

The `Encrypter`/`Decrypter` interfaces are still provided for streaming and stateful use cases where amortizing key setup cost matters.

## Why Big-Endian for Binary Format?

Network byte order (big-endian) is the default for binary protocols because:
- Easier to read in hex editors and debuggers
- Consistent with TCP/IP, JPEG, PDF, etc.
- No byte-order concerns for values that never cross architecture boundaries (the envelope format is always read/written by Go)

## Why Not a TLV (Type-Length-Value) Format?

TLV would add complexity without benefit for SHARD's use case. The envelope format has:
- Fixed header size (25 bytes)
- All fields at known offsets
- No nesting

This makes parsing trivial and bounds-checked by construction.

## Key Version as Opaque uint32

Key versions are `uint32` in the envelope header, not a structured object. This is intentional:

- The crypto library should not know about key derivation schemes
- Applications can map version → key material however they want (HKDF, round-robin, etc.)
- No coupling between crypto format and key management policy

## AAD as Byte Sequence

AAD is passed as `[]byte` rather than a structured type. This avoids forcing a specific AAD format on applications. SHARD's convention of `resource:type:id:vN` is documented but not enforced.

## No Cipher agility in V1

The envelope format has a fixed algorithm ID at encryption time and no mechanism for renegotiation. This is intentional for SHARD V1:
- Simpler implementation
- Clear security properties
- Algorithm agility can be added in V2 if needed (would require a new magic number)

## Method Registration is Explicit

Despite having a global registry, methods don't use `init()` functions for auto-registration. Instead:
- AES-GCM is lazily registered on first `envelope.Encrypt` call
- Other methods must be explicitly imported: `import _ "crypto/methods/xchacha20poly1305"`

This avoids import side-effects in libraries that use `crypto/` and makes the dependency graph explicit.
