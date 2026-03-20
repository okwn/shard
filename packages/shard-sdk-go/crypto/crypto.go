// Package crypto provides high-level cryptographic helpers for the SHARD SDK.
//
// This package is a convenience wrapper around the SHARD protocol layer.
// Use it for encrypting and decrypting data with the SHARD envelope format
// without making direct HTTP calls.
//
// # Encryption
//
// The Encrypt and Decrypt functions operate on byte slices and do not
// interact with the SHARD API. They require a 32-byte key and produce
// a standard SHARD envelope.
//
// Example:
//
//	key := []byte(shardCrypto.DeriveKey(masterKey, "org-1", 1))
//
//	// Encrypt
//	envelope, err := crypto.Encrypt(key, []byte("super-secret"), &crypto.EncryptOptions{
//	    KeyVersion: 1,
//	    AAD:        []byte("service:api-key"),
//	})
//
//	// Decrypt
//	plaintext, keyVersion, err := crypto.Decrypt(key, envelope, nil)
//
// # Key Versioning
//
// Key versions allow rotating encryption keys without re-encrypting
// all data at once. Each envelope stores the key version that was
// used. The caller maintains a key ring mapping versions to key bytes.
//
// Example key ring:
//
//	ring := crypto.NewKeyRing()
//	ring.Add(1, masterKeyV1)
//	ring.Add(2, masterKeyV2)
//
// Key, err := ring.Get(keyVersion)
// decrypted, _, err := crypto.Decrypt(key, envelope, nil)
//
// # Method Selection
//
// By default, AES-256-GCM is used. You can also use XChaCha20-Poly1305
// for environments where AES hardware acceleration is unavailable:
//
//	envelope, err := crypto.Encrypt(key, plaintext, &crypto.EncryptOptions{
//	    Method: crypto.XChaCha20Poly1305,
//	})
package crypto

import (
	"github.com/shardhq/shard-sdk-go/protocol"
)

// MethodID identifies a cryptographic method.
type MethodID = protocol.MethodID

const (
	AES256GCM         MethodID = protocol.MethodAES256GCM
	XChaCha20Poly1305 MethodID = protocol.MethodXChaCha20
	AES256KeyWrap     MethodID = protocol.MethodAES256KeyWrap
)

// EncryptOptions configures encryption.
type EncryptOptions = protocol.EncryptOptions

// Encrypt encrypts plaintext using a key and options.
// It returns a SHARD envelope ([]byte) that can be stored or transmitted.
// The key must be 32 bytes. The returned envelope includes the nonce,
// algorithm ID, and key version for decryption.
func Encrypt(key []byte, plaintext []byte, opts *EncryptOptions) ([]byte, error) {
	return protocol.Encrypt(key, plaintext, opts)
}

// Decrypt parses and decrypts a SHARD envelope using a key.
// It returns the plaintext, the key version stored in the envelope,
// and any error. The caller should use the key version to select
// the correct decryption key from a key ring.
func Decrypt(key []byte, envelope []byte) ([]byte, uint32, error) {
	return protocol.Decrypt(key, envelope)
}

// DecryptWithAAD decrypts a SHARD envelope with additional authenticated data.
// The AAD must be identical to what was provided during encryption.
func DecryptWithAAD(key, envelope, aad []byte) ([]byte, uint32, error) {
	return protocol.DecryptWithAAD(key, envelope, aad)
}

// Parse parses a SHARD envelope and returns its header fields.
// This is useful for inspecting the envelope without decrypting.
func Parse(data []byte) (*EnvelopeHeader, error) {
	env, err := protocol.Parse(data)
	if err != nil {
		return nil, err
	}
	return &EnvelopeHeader{
		Version:    env.Version,
		Method:     env.Method,
		KeyVersion: env.KeyVersion,
		NonceLen:   len(env.Nonce),
	}, nil
}

// EnvelopeHeader describes a parsed envelope without exposing ciphertext.
type EnvelopeHeader struct {
	Version    uint8
	Method     MethodID
	KeyVersion uint32
	NonceLen   int
}

// MethodInfo returns metadata about a cryptographic method.
func MethodInfo(id MethodID) (name string, nonceSize, tagSize int, err error) {
	return protocol.MethodInfo(id)
}

// RegisteredMethods returns all supported cryptographic methods.
func RegisteredMethods() []protocol.MethodSpec {
	return protocol.RegisteredMethods()
}
