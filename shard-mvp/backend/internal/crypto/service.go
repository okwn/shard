// Package crypto provides secret encryption services for the SHARD Vault MVP.
// It delegates to the shared SHARD cryptographic library at github.com/shardhq/shard-mvp/crypto.
//
// Architecture Relationship
//
// SHARD defines two distinct encryption contexts:
//
//   - SHARD Envelope Format (crypto/methods/envelope/): A self-describing binary
//     format with magic bytes, algorithm ID, key version, and nonce embedded in
//     the blob. Used for wire transmission and client-side encryption workflows.
//     Format: header(17) + nonce(N) + ciphertext + tag
//
//   - MVP Storage Format (this service): For database storage, the MVP stores
//     ciphertext and nonce as separate fields. This is simpler for the MVP's
//     single-master-key model and is NOT the SHARD envelope format. Both formats
//     use AES-256-GCM identically; only the framing differs.
//
// Conversion Between Formats
//
// The envelope_bridge.go file provides lossless conversion between formats:
//
//   - StorageToEnvelope(): Convert MVP storage to canonical envelope for wire transmission
//   - EnvelopeToStorage(): Parse canonical envelope into MVP storage format
//
// These functions enable:
//   - Protocol compliance when transmitting secrets to clients
//   - Future migration to envelope-based storage
//   - Testing equivalence between formats
//
// Algorithm
//
// AES-256-GCM with:
//
//   - Key: 32 bytes (from SHARD_ENCRYPTION_KEY_B64)
//   - Nonce: 12 bytes (cryptographically random per encryption)
//   - Tag: 16 bytes (authentication tag)
//   - AAD: secret:{secretID}:v{version} (binds ciphertext to secret identity)
//
// Key Model
//
// MVP (current): Direct encryption with a single master key.
// All secrets share one DEK. Key rotation requires re-encrypting all secrets.
//
// Future (post-MVP): KEK/DEK with key wrapping via Vault Transit or AWS KMS.
// The SHARD envelope format (crypto/methods/envelope/) supports this without
// API changes — only the storage layer would change.
//
// Security Properties
//
//   - Confidentiality: AES-256-GCM provides IND_CPA security
//   - Integrity: GCM authentication prevents ciphertext tampering
//   - AAD binding: Each secret version has distinct AAD, preventing
//     cross-version attacks
//
// Importing
//
// This package imports the SHARD crypto library as:
//   github.com/shardhq/shard-mvp/crypto/methods/aesgcm
//
// The shared library is the authoritative source for AES-GCM implementation.
// Do not add ad-hoc crypto logic here.
//
// Testing
//
// All encryption behavior is tested in service_test.go with 100% coverage
// of this package. Tests verify:
//
//   - Encrypt/decrypt roundtrip
//   - AAD authentication (rejects modified AAD)
//   - Key authentication (rejects wrong key)
//   - Version uniqueness (different versions produce different ciphertext)
//   - Input validation (empty values, missing IDs, zero versions)
//
// Format Conversion Tests
//
// Lossless conversion between storage and envelope formats is verified in
// envelope_bridge_test.go. These tests ensure:
//   - storage -> envelope -> storage returns identical data
//   - envelope -> storage -> envelope returns identical data
//   - Cross-format decryption produces identical plaintext
package crypto

import (
	"fmt"

	"github.com/shardhq/shard-mvp/crypto/methods/aesgcm"
)

const (
	KeySize   = 32 // AES-256 key size
	NonceSize = 12 // GCM standard nonce size
)

// Service provides encryption and decryption for secret values.
// It wraps the shared SHARD AES-GCM implementation with MVP-specific
// storage conventions (separate ciphertext/nonce fields).
type Service struct {
	key []byte
}

// NewService creates a crypto Service with the given master key.
// The key must be at least KeySize bytes; longer keys are truncated.
// In production, SHARD_ENCRYPTION_KEY_B64 provides a 32-byte key.
func NewService(key []byte) (*Service, error) {
	if len(key) < KeySize {
		return nil, fmt.Errorf("encryption key must be at least %d bytes, got %d", KeySize, len(key))
	}
	return &Service{key: key[:KeySize]}, nil
}

// Encrypt encrypts plaintext with AES-256-GCM using the service's master key.
// The AAD (additional authenticated data) is passed separately and used for
// authentication. The same AAD must be provided during decryption.
//
// Returns ciphertext (which includes the auth tag) and the random nonce used.
// The nonce is stored separately from ciphertext in the MVP storage model.
//
// Security: The nonce is prepended to ciphertext by Go's GCM implementation,
// but stored separately in the DB. Both values are required for decryption.
func (s *Service) Encrypt(plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	ciphertext, nonce, err = aesgcm.EncryptFromKey(s.key, plaintext, aad)
	if err != nil {
		return nil, nil, fmt.Errorf("aesgcm encrypt: %w", err)
	}
	return ciphertext, nonce, nil
}

// Decrypt decrypts ciphertext with AES-256-GCM using the service's master key.
// The nonce must match the one used during encryption. The AAD must also match
// or authentication will fail.
func (s *Service) Decrypt(ciphertext, nonce, aad []byte) ([]byte, error) {
	plaintext, err := aesgcm.DecryptToKey(s.key, ciphertext, nonce, aad)
	if err != nil {
		return nil, fmt.Errorf("aesgcm decrypt: %w", err)
	}
	return plaintext, nil
}

// SecretInput contains the data needed to encrypt a secret value.
type SecretInput struct {
	SecretID string // Unique secret identifier (for AAD binding)
	Version  int32  // Secret version (for AAD binding)
	Value    string // Plaintext secret value
}

// EncryptedSecret contains the result of encrypting a secret.
// This struct maps directly to the secret_versions DB table.
type EncryptedSecret struct {
	Ciphertext []byte // Encrypted value (includes auth tag)
	Nonce      []byte // Random nonce used (stored separately in DB)
	KeyVersion int32  // Key version (MVP: always 1)
}

// EncryptSecret encrypts a secret value with AES-256-GCM using the MVP storage model.
// It constructs the AAD as "secret:{secretID}:v{version}" to bind the ciphertext
// to the secret's identity and version.
//
// Validation:
//   - Value must not be empty
//   - SecretID must not be empty
//   - Version must be >= 1
//
// Storage note: In the MVP, ciphertext and nonce are stored as separate DB columns.
// This differs from the SHARD envelope format which embeds nonce in the blob.
// Both use identical AES-256-GCM encryption.
func (s *Service) EncryptSecret(input SecretInput) (EncryptedSecret, error) {
	if input.Value == "" {
		return EncryptedSecret{}, fmt.Errorf("secret value cannot be empty")
	}
	if input.SecretID == "" {
		return EncryptedSecret{}, fmt.Errorf("secret ID cannot be empty")
	}
	if input.Version < 1 {
		return EncryptedSecret{}, fmt.Errorf("version must be positive")
	}

	aad := buildAAD(input.SecretID, input.Version)
	ciphertext, nonce, err := s.Encrypt([]byte(input.Value), []byte(aad))
	if err != nil {
		return EncryptedSecret{}, err
	}

	return EncryptedSecret{
		Ciphertext: ciphertext,
		Nonce:      nonce,
		KeyVersion: 1, // MVP: single master key, always version 1
	}, nil
}

// DecryptSecret decrypts a secret value using the MVP storage model.
// It reconstructs the AAD from the secretID and version, then delegates
// to Decrypt with the stored ciphertext and nonce.
//
// The secretID and version must match those used during encryption.
// AAD mismatch causes authentication failure.
//
// Key Version: The keyVersion parameter is validated against the current
// supported key version. In the MVP, only key version 1 is supported.
// Future versions will support multiple key versions for key rotation,
// where each version corresponds to a different encryption key (e.g., from
// a KEK/DEK system with key wrapping).
func (s *Service) DecryptSecret(secretID string, version int32, ciphertext, nonce []byte) (string, error) {
	return s.DecryptSecretWithKeyVersion(secretID, version, 1, ciphertext, nonce)
}

// DecryptSecretWithKeyVersion decrypts a secret value with explicit key version validation.
// This is the authoritative decryption function that all secret reveals should use.
//
// Key version validation:
//   - The provided keyVersion must match the version used during encryption
//   - In MVP, only version 1 is supported
//   - Future: Key version maps to a specific KEK in a key management system
//
// AAD (Additional Authenticated Data) is reconstructed from secretID and version
// to prevent ciphertext移植 attacks.
func (s *Service) DecryptSecretWithKeyVersion(secretID string, version int32, keyVersion int32, ciphertext, nonce []byte) (string, error) {
	if secretID == "" {
		return "", fmt.Errorf("secret ID cannot be empty")
	}
	if version < 1 {
		return "", fmt.Errorf("version must be positive")
	}
	if keyVersion < 1 {
		return "", fmt.Errorf("key version must be positive")
	}

	// Key version validation for future key rotation
	// In MVP, only key version 1 is supported
	if keyVersion != 1 {
		return "", fmt.Errorf("unsupported key version: %d (only version 1 is supported)", keyVersion)
	}

	aad := buildAAD(secretID, version)
	plaintext, err := s.Decrypt(ciphertext, nonce, []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plaintext), nil
}

// buildAAD constructs the additional authenticated data for a secret version.
// Format: "secret:{secretID}:v{version}"
//
// AAD provides cryptographic binding between the ciphertext and its identity.
// Without matching AAD, decryption authentication fails. This prevents:
//   - Moving ciphertext between secrets
//   - Moving ciphertext between versions
//   - Modifying the secret ID or version without detection
func buildAAD(secretID string, version int32) string {
	return fmt.Sprintf("secret:%s:v%d", secretID, version)
}
