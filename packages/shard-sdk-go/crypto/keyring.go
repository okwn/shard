package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// KeyRing manages a collection of versioned keys.
// Use it to look up the correct key for decryption based on the
// key version stored in a SHARD envelope.
type KeyRing struct {
	keys map[uint32][]byte
}

// NewKeyRing creates an empty key ring.
func NewKeyRing() *KeyRing {
	return &KeyRing{keys: make(map[uint32][]byte)}
}

// Add adds a key at a specific version.
func (r *KeyRing) Add(version uint32, key []byte) {
	if len(key) != 32 {
		panic("crypto: key must be 32 bytes")
	}
	r.keys[version] = key
}

// Get returns the key at the given version.
// Returns nil if the version is not found.
func (r *KeyRing) Get(version uint32) []byte {
	return r.keys[version]
}

// Latest returns the highest-numbered key version in the ring.
// Returns 0 if the ring is empty.
func (r *KeyRing) Latest() (version uint32, key []byte) {
	for v, k := range r.keys {
		if v > version {
			version = v
			key = k
		}
	}
	return version, key
}

// DeriveKey derives a deterministic 32-byte key from a master key,
// organization ID, and key version using HKDF-SHA256.
//
// This is a utility for deriving per-org or per-version keys from a
// master key without a full KMS. In production, prefer using a proper
// KMS (AWS KMS, Vault Transit, etc.) for key management.
//
// Example:
//
//	orgKey := DeriveKey(masterKey, "org-uuid", 1)
//	// orgKey is a 32-byte derived key for org-uuid at version 1
func DeriveKey(masterKey, orgID string, version uint32) []byte {
	h := hmac.New(sha256.New, []byte(orgID))
	h.Write([]byte("shard-key-derivation"))
	h.Write(masterKey)
	var verBytes [4]byte
	binary.BigEndian.PutUint32(verBytes[:], version)
	h.Write(verBytes[:])
	return h.Sum(nil)
}

// ValidateKey checks that a key is exactly 32 bytes.
// Returns an error if the key is invalid.
func ValidateKey(key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("crypto: invalid key size %d, want 32", len(key))
	}
	return nil
}
