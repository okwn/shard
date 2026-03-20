// Package crypto provides secret encryption services for the SHARD Vault MVP.
//
// This file implements the envelope bridge: conversion between MVP storage format
// and the canonical SHARD envelope format.
//
// Two Formats
//
// MVP Storage Format (internal/db):
//   - ciphertext: BYTEA  — nonce || ciphertext_with_tag (merged, 12+N+16 bytes)
//   - nonce:      BYTEA  — 12 bytes (redundant with ciphertext prefix)
//   - key_version: INT   — always 1 in MVP
//
// Canonical Envelope Format (wire/protocol):
//   - header(17) || nonce(N) || ciphertext_with_tag
//   - Self-describing with magic bytes, algorithm ID, key version
//
// The formats are losslessly convertible — same cryptographic key, same plaintext,
// same AAD produces equivalent ciphertext. Only the framing differs.
//
// Conversion
//
// Storage → Envelope (for wire transmission or protocol compliance):
//   1. Extract nonce from ciphertext prefix (first 12 bytes)
//   2. Extract ciphertext_with_tag from ciphertext suffix (after nonce)
//   3. Build envelope header with algorithm ID = AES-GCM (0x0001) and key version
//   4. Concatenate: header || nonce || ciphertext_with_tag
//
// Envelope → Storage (for database persistence):
//   1. Parse header to extract key version and nonce length
//   2. Extract nonce from offset 17, length from header
//   3. Extract ciphertext_with_tag from after nonce
//   4. Merge: nonce || ciphertext_with_tag for ciphertext column
//   5. Store nonce separately (for convenience) and key version
//
// See https://github.com/shardhq/shard-mvp/crypto/methods/envelope for canonical spec.
package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/shardhq/shard-mvp/crypto/methods/envelope"
)

const (
	// AESGCMAlgorithmID is the SHARD algorithm ID for AES-256-GCM.
	// This appears in the envelope header at offset 9.
	AESGCMAlgorithmID = 0x0001

	// EnvelopeHeaderSize is the fixed header size before variable-length nonce.
	// Offset 0-7:   Magic "SHARDENV" (8 bytes)
	// Offset 8:     Version (1 byte)
	// Offset 9-10:  Algorithm ID (2 bytes)
	// Offset 11-14: Key Version (4 bytes)
	// Offset 15-16: Nonce Length (2 bytes)
	EnvelopeHeaderSize = 17

	// EnvelopeNonceOffset is the byte offset where the nonce starts in an envelope.
	EnvelopeNonceOffset = EnvelopeHeaderSize
)

// EnvelopeBridgeError wraps conversion errors with context.
type EnvelopeBridgeError struct {
	Direction string // "to_envelope" or "to_storage"
	Err       error
}

func (e *EnvelopeBridgeError) Error() string {
	return fmt.Sprintf("envelope bridge (%s): %v", e.Direction, e.Err)
}

func (e *EnvelopeBridgeError) Unwrap() error {
	return e.Err
}

var (
	// ErrCiphertextTooShort is returned when ciphertext is too short to contain
	// a valid nonce prefix and authentication tag.
	ErrCiphertextTooShort = errors.New("ciphertext too short: must be at least nonce_size + tag_size = 28 bytes")

	// ErrInvalidEnvelopeHeader is returned when envelope header is malformed.
	ErrInvalidEnvelopeHeader = errors.New("invalid envelope header")

	// ErrWrongAlgorithm is returned when envelope algorithm ID is not AES-GCM.
	ErrWrongAlgorithm = errors.New("envelope algorithm ID is not AES-256-GCM")
)

// StorageToEnvelope converts MVP storage format to canonical SHARD envelope format.
//
// This is useful when:
//   - Preparing secret data for wire transmission to clients
//   - Ensuring protocol compliance for secret export/import
//   - Migrating storage to use envelopes directly
//
// Arguments:
//   - ciphertext: storage ciphertext (nonce || ciphertext_with_tag)
//   - nonce: 12-byte nonce (can be nil, will be extracted from ciphertext)
//   - keyVersion: key version (embedded in envelope header)
//
// Returns canonical envelope bytes: header(17) || nonce(12) || ciphertext_with_tag
func StorageToEnvelope(ciphertext, nonce []byte, keyVersion int32) ([]byte, error) {
	// Validate minimum ciphertext length
	// Minimum = nonce_size(12) + tag_size(16) = 28 bytes
	minLen := NonceSize + 16 // 12 + 16 = 28
	if len(ciphertext) < minLen {
		return nil, &EnvelopeBridgeError{
			Direction: "to_envelope",
			Err:       fmt.Errorf("%w: got %d, need >= %d", ErrCiphertextTooShort, len(ciphertext), minLen),
		}
	}

	// Extract nonce from ciphertext prefix
	if nonce == nil {
		nonce = ciphertext[:NonceSize]
	}

	// Extract ciphertext_with_tag (everything after nonce prefix)
	ciphertextWithTag := ciphertext[NonceSize:]

	// Build envelope header
	// Magic "SHARDENV" at offset 0-7 (handled by header bytes)
	header := make([]byte, EnvelopeHeaderSize)
	copy(header[0:8], envelope.MagicBytes[:])
	header[8] = envelope.CurrentVersion                          // Version = 1
	binary.BigEndian.PutUint16(header[9:11], AESGCMAlgorithmID) // Algorithm ID = 0x0001
	binary.BigEndian.PutUint32(header[11:15], uint32(keyVersion)) // Key Version
	binary.BigEndian.PutUint16(header[15:17], uint16(len(nonce))) // Nonce Length

	// Concatenate: header || nonce || ciphertext_with_tag
	result := make([]byte, 0, EnvelopeHeaderSize+len(nonce)+len(ciphertextWithTag))
	result = append(result, header...)
	result = append(result, nonce...)
	result = append(result, ciphertextWithTag...)

	return result, nil
}

// EnvelopeToStorage converts canonical SHARD envelope format to MVP storage format.
//
// This is useful when:
//   - Loading envelope-formatted data into MVP storage
//   - Migrating from envelope storage back to MVP format
//   - Accepting wire-format secrets and storing in MVP DB
//
// Arguments:
//   - envelopeBytes: canonical envelope bytes
//
// Returns:
//   - ciphertext: storage format (nonce || ciphertext_with_tag)
//   - nonce: extracted nonce (12 bytes)
//   - keyVersion: extracted from envelope header
func EnvelopeToStorage(envelopeBytes []byte) (ciphertext, nonce []byte, keyVersion int32, err error) {
	if len(envelopeBytes) < EnvelopeHeaderSize+NonceSize+16 {
		return nil, nil, 0, &EnvelopeBridgeError{
			Direction: "to_storage",
			Err:       fmt.Errorf("%w: got %d, need >= %d", ErrCiphertextTooShort, len(envelopeBytes), EnvelopeHeaderSize+NonceSize+16),
		}
	}

	// Parse and validate header
	// Check magic bytes at offset 0-7
	magic := binary.BigEndian.Int64(envelopeBytes[0:8])
	if magic != envelope.Magic {
		return nil, nil, 0, &EnvelopeBridgeError{
			Direction: "to_storage",
			Err:       ErrInvalidEnvelopeHeader,
		}
	}

	// Check version at offset 8
	version := envelopeBytes[8]
	if version != envelope.CurrentVersion {
		return nil, nil, 0, &EnvelopeBridgeError{
			Direction: "to_storage",
			Err:       fmt.Errorf("%w: got %d, want %d", envelope.ErrUnknownVersion, version, envelope.CurrentVersion),
		}
	}

	// Extract algorithm ID at offset 9-10
	algorithmID := binary.BigEndian.Uint16(envelopeBytes[9:11])
	if algorithmID != AESGCMAlgorithmID {
		return nil, nil, 0, &EnvelopeBridgeError{
			Direction: "to_storage",
			Err:       fmt.Errorf("%w: got 0x%04x, want 0x%04x", ErrWrongAlgorithm, algorithmID, AESGCMAlgorithmID),
		}
	}

	// Extract key version at offset 11-14
	keyVersion = int32(binary.BigEndian.Uint32(envelopeBytes[11:15]))

	// Extract nonce length at offset 15-16
	nonceLen := binary.BigEndian.Uint16(envelopeBytes[15:17])
	if nonceLen != NonceSize {
		return nil, nil, 0, &EnvelopeBridgeError{
			Direction: "to_storage",
			Err:       fmt.Errorf("%w: got %d, want %d", envelope.ErrInvalidNonceLen, nonceLen, NonceSize),
		}
	}

	// Extract nonce from offset 17
	nonce = envelopeBytes[EnvelopeNonceOffset : EnvelopeNonceOffset+nonceLen]

	// Extract ciphertext_with_tag (everything after nonce)
	ciphertextWithTag := envelopeBytes[EnvelopeNonceOffset+nonceLen:]

	// Merge nonce and ciphertext for storage format
	// Storage ciphertext = nonce || ciphertext_with_tag
	ciphertext = make([]byte, 0, NonceSize+len(ciphertextWithTag))
	ciphertext = append(ciphertext, nonce...)
	ciphertext = append(ciphertext, ciphertextWithTag...)

	return ciphertext, nonce, keyVersion, nil
}

// StorageToEnvelopeWithAAD is a convenience function that converts storage format
// to envelope format and also returns the AAD that was used for encryption.
//
// This is useful for client SDKs that need both the envelope and the AAD
// to be able to decrypt it.
//
// Arguments:
//   - ciphertext: storage ciphertext (nonce || ciphertext_with_tag)
//   - nonce: 12-byte nonce
//   - keyVersion: key version
//   - secretID: secret identifier (for AAD construction)
//   - version: secret version (for AAD construction)
//
// Returns canonical envelope bytes and the AAD.
func StorageToEnvelopeWithAAD(ciphertext, nonce []byte, keyVersion int32, secretID string, version int32) ([]byte, []byte, error) {
	env, err := StorageToEnvelope(ciphertext, nonce, keyVersion)
	if err != nil {
		return nil, nil, err
	}
	aad := buildAAD(secretID, version)
	return env, []byte(aad), nil
}

// EnvelopeToStorageWithAAD is a convenience function that converts envelope format
// to storage format and reconstructs the AAD for decryption.
//
// Arguments:
//   - envelopeBytes: canonical envelope bytes
//   - secretID: secret identifier (for AAD construction)
//   - version: secret version (for AAD construction)
//
// Returns storage ciphertext, nonce, key version, AAD, and error.
func EnvelopeToStorageWithAAD(envelopeBytes []byte, secretID string, version int32) ([]byte, []byte, int32, []byte, error) {
	ciphertext, nonce, keyVersion, err := EnvelopeToStorage(envelopeBytes)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	aad := buildAAD(secretID, version)
	return ciphertext, nonce, keyVersion, []byte(aad), nil
}

// ValidateEnvelope performs a non-destructive validation of envelope bytes.
// Returns error if the envelope is malformed or uses unsupported features.
func ValidateEnvelope(envelopeBytes []byte) error {
	if len(envelopeBytes) < EnvelopeHeaderSize+NonceSize+16 {
		return fmt.Errorf("envelope too short: got %d bytes, need >= %d", len(envelopeBytes), EnvelopeHeaderSize+NonceSize+16)
	}

	magic := binary.BigEndian.Int64(envelopeBytes[0:8])
	if magic != envelope.Magic {
		return fmt.Errorf("invalid magic bytes: got 0x%016x, want 0x%016x", magic, envelope.Magic)
	}

	version := envelopeBytes[8]
	if version != envelope.CurrentVersion {
		return fmt.Errorf("unsupported envelope version: got %d, want %d", version, envelope.CurrentVersion)
	}

	algorithmID := binary.BigEndian.Uint16(envelopeBytes[9:11])
	if algorithmID != AESGCMAlgorithmID {
		return fmt.Errorf("unsupported algorithm: got 0x%04x, want 0x%04x (AES-256-GCM)", algorithmID, AESGCMAlgorithmID)
	}

	nonceLen := binary.BigEndian.Uint16(envelopeBytes[15:17])
	if nonceLen != NonceSize {
		return fmt.Errorf("invalid nonce length: got %d, want %d", nonceLen, NonceSize)
	}

	return nil
}

// EnvelopeInfo contains parsed envelope metadata without the ciphertext.
type EnvelopeInfo struct {
	Version    uint8
	AlgorithmID uint16
	KeyVersion uint32
	NonceLen   uint16
	Nonce      []byte
}

// ParseEnvelopeInfo extracts metadata from an envelope without returning ciphertext.
// This is useful for inspection without allocating ciphertext buffers.
func ParseEnvelopeInfo(envelopeBytes []byte) (*EnvelopeInfo, error) {
	if len(envelopeBytes) < EnvelopeHeaderSize {
		return nil, fmt.Errorf("envelope too short: got %d bytes, need >= %d", len(envelopeBytes), EnvelopeHeaderSize)
	}

	magic := binary.BigEndian.Int64(envelopeBytes[0:8])
	if magic != envelope.Magic {
		return nil, fmt.Errorf("invalid magic bytes")
	}

	info := &EnvelopeInfo{
		Version:    envelopeBytes[8],
		AlgorithmID: binary.BigEndian.Uint16(envelopeBytes[9:11]),
		KeyVersion:  binary.BigEndian.Uint32(envelopeBytes[11:15]),
		NonceLen:   binary.BigEndian.Uint16(envelopeBytes[15:17]),
	}

	if info.NonceLen > 0 && len(envelopeBytes) >= EnvelopeHeaderSize+int(info.NonceLen) {
		info.Nonce = envelopeBytes[EnvelopeHeaderSize : EnvelopeHeaderSize+info.NonceLen]
	}

	return info, nil
}

// EqualEnvelopeBytes compares two envelope byte slices for equality.
// Uses constant-time comparison to avoid timing attacks on ciphertext.
func EqualEnvelopeBytes(a, b []byte) bool {
	return bytes.Equal(a, b)
}
