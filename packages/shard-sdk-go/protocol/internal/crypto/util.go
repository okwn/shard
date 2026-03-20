// Package internal/crypto provides the cryptographic primitives used by the
// SHARD protocol package. It wraps the core SHARD crypto library.
//
// This package is internal to the SDK and should not be imported by consumers.
package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/shardhq/shard-mvp/crypto/methods/aesgcm"
	"github.com/shardhq/shard-mvp/crypto/methods/keywrap"
	"github.com/shardhq/shard-mvp/crypto/methods/xchacha20poly1305"
)

var (
	ErrUnknownMethod = errors.New("crypto: unknown method ID")
	ErrInvalidKey    = errors.New("crypto: invalid key")
	ErrWrongNonceSize = errors.New("crypto: nonce size mismatch")
)

// MethodInfo describes a registered cryptographic method.
type MethodInfo struct {
	Name      string
	ID        uint16
	NonceSize int
	TagSize   int
	KeySize   int
	IsAEAD    bool // true for AES-GCM and XChaCha20, false for KeyWrap
}

var (
	globalRegistry = map[uint16]MethodInfo{
		0x0001: {Name: "AES-256-GCM", ID: 0x0001, NonceSize: 12, TagSize: 16, KeySize: 32, IsAEAD: true},
		0x0002: {Name: "XChaCha20-Poly1305", ID: 0x0002, NonceSize: 24, TagSize: 16, KeySize: 32, IsAEAD: true},
		0x0003: {Name: "AES-256-KeyWrap", ID: 0x0003, NonceSize: 0, TagSize: 8, KeySize: 32, IsAEAD: false},
	}

	registerOnce sync.Once
)

func register() {
	registerOnce.Do(func() {
		aesgcm.Register()
		xchacha20poly1305.Register()
		keywrap.Register()
	})
}

// GetMethodInfo returns metadata for a method by ID.
func GetMethodInfo(id uint16) (MethodInfo, error) {
	register()
	info, ok := globalRegistry[id]
	if !ok {
		return MethodInfo{}, fmt.Errorf("%w: 0x%04X", ErrUnknownMethod, id)
	}
	return info, nil
}

// GenerateNonce generates a cryptographically random nonce for the given method.
// Returns nil for KeyWrap (no nonce used).
func GenerateNonce(methodID uint16) ([]byte, error) {
	info, err := GetMethodInfo(methodID)
	if err != nil {
		return nil, err
	}
	if info.NonceSize == 0 {
		return nil, nil
	}
	nonce := make([]byte, info.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce generation failed: %w", err)
	}
	return nonce, nil
}

// Encrypt encrypts plaintext using the specified method and key.
// AAD is optional and may be nil. For KeyWrap, AAD is ignored.
// The returned ciphertext is WITHOUT the nonce prefix.
// For AEAD methods, ciphertext is: encrypted || tag.
func Encrypt(methodID uint16, key, plaintext, nonce, aad []byte) ([]byte, error) {
	register()
	info, err := GetMethodInfo(methodID)
	if err != nil {
		return nil, err
	}
	if info.NonceSize > 0 && len(nonce) != info.NonceSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongNonceSize, len(nonce), info.NonceSize)
	}

	switch methodID {
	case 0x0001:
		ct, _, err := aesgcm.EncryptFromKey(key, plaintext, aad)
		if err != nil {
			return nil, err
		}
		return ct[info.NonceSize:], nil

	case 0x0002:
		ct, _, err := xchacha20poly1305.EncryptFromKey(key, plaintext, aad)
		if err != nil {
			return nil, err
		}
		return ct[info.NonceSize:], nil

	case 0x0003:
		wrapped, err := keywrap.Wrap(key, plaintext)
		if err != nil {
			return nil, err
		}
		return wrapped, nil

	default:
		return nil, fmt.Errorf("%w: 0x%04X", ErrUnknownMethod, methodID)
	}
}

// Decrypt decrypts ciphertext using the specified method, key, and nonce.
// For AEAD methods, ciphertext should NOT include the nonce prefix
// (nonce is passed separately and prepended internally for the AEAD operation).
// For KeyWrap, nonce is ignored. AAD is ignored (use DecryptWithAAD instead).
func Decrypt(methodID uint16, key, nonce, ciphertext []byte) ([]byte, error) {
	return DecryptWithAAD(methodID, key, nonce, ciphertext, nil)
}

// DecryptWithAAD decrypts ciphertext with additional authenticated data.
func DecryptWithAAD(methodID uint16, key, nonce, ciphertext, aad []byte) ([]byte, error) {
	register()
	info, err := GetMethodInfo(methodID)
	if err != nil {
		return nil, err
	}
	if info.NonceSize > 0 && len(nonce) != info.NonceSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongNonceSize, len(nonce), info.NonceSize)
	}

	switch methodID {
	case 0x0001:
		ctWithNonce := append(nonce, ciphertext...)
		return aesgcm.DecryptToKey(key, ctWithNonce, nonce, aad)

	case 0x0002:
		ctWithNonce := append(nonce, ciphertext...)
		return xchacha20poly1305.DecryptToKey(key, ctWithNonce, nonce, aad)

	case 0x0003:
		// KeyWrap doesn't support AAD
		return keywrap.Unwrap(key, ciphertext)

	default:
		return nil, fmt.Errorf("%w: 0x%04X", ErrUnknownMethod, methodID)
	}
}

// NewAEAD returns an AEAD for the given method and key.
// Returns an error if the method is not an AEAD method.
func NewAEAD(methodID uint16, key []byte) (cipher.AEAD, error) {
	register()
	switch methodID {
	case 0x0001:
		return aesgcm.NewSealerUnsealer(key)
	case 0x0002:
		return xchacha20poly1305.NewSealerUnsealer(key)
	default:
		return nil, fmt.Errorf("crypto: method 0x%04X is not an AEAD method", methodID)
	}
}

// StringifyMethodID returns a human-readable name for a method ID.
func StringifyMethodID(id uint16) string {
	if info, ok := globalRegistry[id]; ok {
		return info.Name
	}
	return fmt.Sprintf("Unknown(0x%04X)", id)
}

var _ = cipher.AEAD(nil)
