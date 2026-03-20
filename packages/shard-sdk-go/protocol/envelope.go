package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/shardhq/shard-sdk-go/protocol/internal/crypto"
)

// Magic is the 8-byte SHARD envelope magic: "SHARDENV"
// This is the canonical wire format identifier.
// Offset 0-7: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56 = "SHARDENV"
// Offset 8: Version byte (currently 1), NOT part of the magic.
var Magic = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}

// HeaderPrefixSize is the fixed header size in bytes (magic + version + algoID + keyVersion + nonceLen).
const HeaderPrefixSize = 17

var (
	ErrMalformedEnvelope  = errors.New("protocol: malformed envelope")
	ErrWrongMagic         = errors.New("protocol: wrong magic bytes")
	ErrUnknownAlgorithm   = errors.New("protocol: unknown algorithm ID")
	ErrInvalidNonceLen    = errors.New("protocol: invalid nonce length")
	ErrTruncated          = errors.New("protocol: truncated data")
	ErrDecryptionFailed   = errors.New("protocol: decryption failed (tag mismatch or corrupt data)")
	ErrUnsupportedVersion = errors.New("protocol: unsupported protocol version")
)

// Envelope represents a parsed SHARD protocol envelope.
// All fields are read-only; use Bytes() to serialize.
type Envelope struct {
	Version     uint8
	Method      MethodID
	KeyVersion  uint32
	Nonce       []byte
	Ciphertext  []byte
}

// Header returns the envelope header fields as a readable struct.
// This is a convenience accessor; the raw header bytes are not exported.
type Header struct {
	Version    uint8
	Method     MethodID
	KeyVersion uint32
	NonceLen   uint16
}

// Parse parses a SHARD envelope from raw bytes.
// Returns the parsed envelope or a descriptive error.
// The returned envelope shares storage with the input slice.
func Parse(data []byte) (*Envelope, error) {
	if len(data) < HeaderPrefixSize {
		return nil, fmt.Errorf("%w: need at least %d bytes, got %d", ErrMalformedEnvelope, HeaderPrefixSize, len(data))
	}

	if !hmac.Equal(data[:8], Magic) {
		return nil, fmt.Errorf("%w: got %x", ErrWrongMagic, data[:8])
	}

	if data[8] != 1 {
		return nil, fmt.Errorf("%w: version=%d", ErrUnsupportedVersion, data[8])
	}

	method := MethodID(binary.BigEndian.Uint16(data[9:]))
	_, err := crypto.GetMethodInfo(uint16(method))
	if err != nil {
		return nil, fmt.Errorf("%w: method=%s", ErrUnknownAlgorithm, method)
	}

	keyVersion := binary.BigEndian.Uint32(data[11:])
	nonceLen := binary.BigEndian.Uint16(data[15:])

	if nonceLen < 12 || nonceLen > 32 {
		return nil, fmt.Errorf("%w: got %d, want [12, 32]", ErrInvalidNonceLen, nonceLen)
	}

	nonceStart := HeaderPrefixSize
	nonceEnd := nonceStart + int(nonceLen)
	if len(data) < nonceEnd {
		return nil, fmt.Errorf("%w: need %d bytes for nonce, have %d", ErrTruncated, nonceEnd, len(data))
	}

	ctStart := nonceEnd
	if len(data) < ctStart+16 {
		return nil, fmt.Errorf("%w: ciphertext too short", ErrMalformedEnvelope)
	}

	return &Envelope{
		Version:    data[8],
		Method:     method,
		KeyVersion: keyVersion,
		Nonce:      data[nonceStart:nonceEnd],
		Ciphertext: data[ctStart:],
	}, nil
}

// Bytes serializes the envelope to a byte slice.
// Returns a byte-for-byte stable representation for the given fields.
func (e *Envelope) Bytes() ([]byte, error) {
	if len(e.Nonce) < 12 || len(e.Nonce) > 32 {
		return nil, fmt.Errorf("%w: nonce length %d", ErrInvalidNonceLen, len(e.Nonce))
	}

	methodInfo, err := crypto.GetMethodInfo(uint16(e.Method))
	if err != nil {
		return nil, err
	}

	if len(e.Nonce) != methodInfo.NonceSize {
		return nil, fmt.Errorf("protocol: nonce size mismatch for method %s: got %d, want %d",
			e.Method, len(e.Nonce), methodInfo.NonceSize)
	}

	size := HeaderPrefixSize + len(e.Nonce) + len(e.Ciphertext)
	buf := make([]byte, size)
	offset := 0

	copy(buf[offset:offset+8], Magic)
	offset += 8

	buf[offset] = e.Version
	offset++

	binary.BigEndian.PutUint16(buf[offset:], uint16(e.Method))
	offset += 2

	binary.BigEndian.PutUint32(buf[offset:], e.KeyVersion)
	offset += 4

	binary.BigEndian.PutUint16(buf[offset:], uint16(len(e.Nonce)))
	offset += 2

	copy(buf[offset:offset+len(e.Nonce)], e.Nonce)
	offset += len(e.Nonce)

	copy(buf[offset:], e.Ciphertext)

	return buf, nil
}

// Encrypt creates a new SHARD envelope by encrypting plaintext with the given key
// and options. The key version is stored in the envelope for key rotation support.
// AEAD authentication is provided; pass AAD to bind the ciphertext to a context.
func Encrypt(key []byte, plaintext []byte, opts *EncryptOptions) ([]byte, error) {
	if opts == nil {
		opts = &EncryptOptions{}
	}

	methodID := opts.Method
	if methodID == 0 {
		methodID = MethodAES256GCM
	}

	nonce, err := crypto.GenerateNonce(uint16(methodID))
	if err != nil {
		return nil, err
	}

	ciphertext, err := crypto.Encrypt(uint16(methodID), key, plaintext, nonce, opts.AAD)
	if err != nil {
		return nil, fmt.Errorf("protocol: encrypt: %w", err)
	}

	env := &Envelope{
		Version:    1,
		Method:     methodID,
		KeyVersion: opts.KeyVersion,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}

	return env.Bytes()
}

// Decrypt parses and decrypts a SHARD envelope.
// Returns the plaintext, the key version from the envelope, and any error.
// The caller is responsible for selecting the correct key based on keyVersion.
func Decrypt(key []byte, envelopeData []byte) ([]byte, uint32, error) {
	env, err := Parse(envelopeData)
	if err != nil {
		return nil, 0, err
	}

	plaintext, err := crypto.Decrypt(uint16(env.Method), key, env.Nonce, env.Ciphertext)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}

	return plaintext, env.KeyVersion, nil
}

// DecryptWithAAD parses and decrypts a SHARD envelope with additional authenticated data.
// The AAD must match the AAD used during encryption or authentication will fail.
func DecryptWithAAD(key []byte, envelopeData, aad []byte) ([]byte, uint32, error) {
	env, err := Parse(envelopeData)
	if err != nil {
		return nil, 0, err
	}

	plaintext, err := crypto.DecryptWithAAD(uint16(env.Method), key, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}

	return plaintext, env.KeyVersion, nil
}

// EncryptOptions configures envelope encryption.
type EncryptOptions struct {
	// KeyVersion is the key version identifier, stored verbatim in the envelope.
	// Use this to track which key was used for key rotation.
	KeyVersion uint32

	// AAD is additional authenticated data. It is authenticated but not encrypted.
	// Common use: bind the ciphertext to a resource identifier.
	// If nil, no AAD is used.
	AAD []byte

	// Method is the cryptographic method. Defaults to AES-256-GCM.
	Method MethodID
}

// GenerateNonce generates a cryptographically random nonce for the given method.
// nonceLen is determined by the method's requirements.
func GenerateNonce(methodID MethodID) ([]byte, error) {
	return crypto.GenerateNonce(uint16(methodID))
}

// MethodInfo returns metadata about a cryptographic method.
func MethodInfo(methodID MethodID) (Name string, NonceSize int, TagSize int, err error) {
	info, err := crypto.GetMethodInfo(uint16(methodID))
	if err != nil {
		return "", 0, 0, err
	}
	return info.Name, info.NonceSize, info.TagSize, nil
}

var (
	_ error = (*Error)(nil)
)

// Error represents a protocol-level error.
type Error struct {
	Code    string
	Message string
	cause   error
}

func (e *Error) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("protocol: %s — %s: %v", e.Code, e.Message, e.cause)
	}
	return fmt.Sprintf("protocol: %s — %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.cause }

// Is reports whether this error matches target.
// It matches if target is the same error type or the same error cause.
func (e *Error) Is(target error) bool {
	if t, ok := target.(*Error); ok {
		return t.Code == e.Code
	}
	return errors.Is(e.cause, target)
}

// NewError creates a new protocol error with a code, message, and optional cause.
func NewError(code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, cause: cause}
}

// ValidationError is a sub-type for input validation failures.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("protocol: validation error on field %q: %s", e.Field, e.Message)
}

var _ error = (*ValidationError)(nil)

// RandomReader is the source of random bytes for nonce generation.
// Exposed for testing; do not change in production.
var RandomReader io.Reader = rand.Reader
