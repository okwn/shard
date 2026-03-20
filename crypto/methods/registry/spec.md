# Method Registry Specification

## Purpose

The registry provides runtime algorithm discovery. It maps numeric IDs to method implementations, allowing the envelope format to dispatch to the correct cipher without compile-time coupling.

## Global vs. Local Registries

Two registry types exist:

### Global Registry (singleton)

```go
func Register(id uint16, method any)
func Get(id uint16) (any, bool)
func MustRegister(id uint16, method any)
```

Uses a package-level `map[uint16]any` protected by `sync.RWMutex`. Initialized lazily on first call to `Get`. Auto-registers AES-256-GCM on first initialization.

Thread-safe. Suitable for long-lived server processes.

### Local Registry (per-instance)

```go
reg := registry.New()
reg.Register(id, method)
reg.Get(id)
```

Useful for:
- Testing (fresh registry per test suite)
- Isolated contexts (tenant-specific registries)
- Protocol implementations that require clean state

## Registration Rules

1. ID 0 is reserved and registration will fail
2. ID collisions are detected and rejected at registration time
3. Registration is idempotent per `New()` instance but not per global registry
4. Methods are stored as `any` — callers must type-assert after `Get`

## Type Safety

After `Get(id)`, callers MUST type-assert to the expected interface:

```go
v, ok := registry.Get(0x0001)
if !ok {
    return ErrUnknownAlgorithm
}
method, ok := v.(crypto.EncrypterFromKey)
if !ok {
    return fmt.Errorf("0x%04X does not implement EncrypterFromKey", id)
}
ciphertext, nonce, err := method.EncryptFromKey(key, plaintext, aad)
```

## Method Resolution

For the SHARD envelope format, the resolution path is:

```
raw bytes → parse header → extract algorithmID → registry.Get(algorithmID)
→ type-assert to EncrypterFromKey → call EncryptFromKey
```

This ensures:
- No method is coupled to the envelope format
- New methods can be added without modifying envelope code
- The envelope is purely serialization logic

## Auto-Initialization

The global registry auto-registers built-in methods on first access. This is controlled by `sync.Once`:

```go
var globalRegistryOnce sync.Once

func getRegistry() *Registry {
    globalRegistryOnce.Do(func() {
        globalRegistry = New()
        aesgcm.Register()
    })
    return globalRegistry
}
```

To add a new auto-registered method, add its `Register()` call to `getRegistry()`.
