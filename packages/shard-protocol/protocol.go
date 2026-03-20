package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	shardcrypto "github.com/shardhq/shard-mvp/crypto"
	"github.com/shardhq/shard-mvp/crypto/methods/aesgcm"
	"github.com/shardhq/shard-mvp/crypto/methods/envelope"
)

const (
	HeaderPrefixSize = 17

	// Magic is the 8-byte SHARD envelope magic: "SHARDENV"
	// This is the canonical wire format identifier.
	// Offset 0-7: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56 = "SHARDENV"
	// Offset 8: Version byte (currently 1), NOT part of the magic.
	Magic = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}

	V1FormatVersion uint8 = 1

	AES256GCM AlgorithmID = 0x0001
)

var (
	ErrUnknownAlgorithm  = errors.New("shard-protocol: algorithm ID not registered")
	ErrMalformedEnvelope = errors.New("shard-protocol: malformed or too-short envelope")
	ErrDecryptionFailed  = errors.New("shard-protocol: decryption failed (tag mismatch or corrupt data)")
)

type AlgorithmID uint16

type Algorithm interface {
	ID()       AlgorithmID
	NonceSize() int
	Encrypt(key, nonce, plaintext, aad []byte) ([]byte, error)
	Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error)
}

var (
	registry     = make(map[AlgorithmID]Algorithm)
	registryLock sync.RWMutex
)

func RegisterAlgorithm(algo Algorithm) {
	registryLock.Lock()
	defer registryLock.Unlock()
	registry[algo.ID()] = algo
}

func getAlgorithm(id AlgorithmID) (Algorithm, error) {
	registryLock.RLock()
	defer registryLock.RUnlock()
	algo, ok := registry[id]
	if !ok {
		return nil, fmt.Errorf("%w: id=%d", ErrUnknownAlgorithm, id)
	}
	return algo, nil
}

type Envelope struct {
	Version     uint8
	Algorithm   AlgorithmID
	KeyVersion  uint32
	Nonce      []byte
	Ciphertext []byte
}

func (e *Envelope) Bytes() ([]byte, error) {
	if len(e.Nonce) == 0 {
		return nil, errors.New("shard-protocol: nonce is required")
	}
	algo, err := getAlgorithm(e.Algorithm)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != algo.NonceSize() {
		return nil, fmt.Errorf("nonce size mismatch: got %d, want %d", len(e.Nonce), algo.NonceSize())
	}

	size := HeaderPrefixSize + len(e.Nonce) + len(e.Ciphertext)
	buf := make([]byte, size)
	offset := 0

	copy(buf[offset:offset+8], Magic[:])
	offset += 8

	buf[offset] = V1FormatVersion
	offset++

	binary.BigEndian.PutUint16(buf[offset:], uint16(e.Algorithm))
	offset += 2

	binary.BigEndian.PutUint32(buf[offset:], e.KeyVersion)
	offset += 4

	binary.BigEndian.PutUint16(buf[offset:], uint16(len(e.Nonce)))
	offset += 2

	copy(buf[offset:], e.Nonce)
	offset += len(e.Nonce)

	copy(buf[offset:], e.Ciphertext)

	return buf, nil
}

func ParseEnvelope(data []byte) (*Envelope, error) {
	if len(data) < HeaderPrefixSize {
		return nil, fmt.Errorf("%w: minimum %d bytes required, got %d", ErrMalformedEnvelope, HeaderPrefixSize, len(data))
	}

	offset := 0

	magic := data[offset : offset+8]
	if !bytes.Equal(magic, Magic[:]) {
		return nil, fmt.Errorf("%w: magic=%x", ErrMalformedEnvelope, magic)
	}
	offset += 8

	version := data[offset]
	offset++
	if version != V1FormatVersion {
		return nil, fmt.Errorf("%w: version=%d", ErrMalformedEnvelope, version)
	}

	algorithm := AlgorithmID(binary.BigEndian.Uint16(data[offset:]))
	offset += 2

	keyVersion := binary.BigEndian.Uint32(data[offset:])
	offset += 4

	nonceLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2

	if nonceLen < 12 || len(data) < HeaderPrefixSize+nonceLen {
		return nil, fmt.Errorf("%w: nonce_len=%d, remaining=%d", ErrMalformedEnvelope, nonceLen, len(data)-HeaderPrefixSize)
	}

	nonce := make([]byte, nonceLen)
	copy(nonce, data[offset:offset+nonceLen])
	offset += nonceLen

	ciphertext := make([]byte, len(data)-offset)
	copy(ciphertext, data[offset:])

	return &Envelope{
		Version:    version,
		Algorithm:  algorithm,
		KeyVersion: keyVersion,
		Nonce:     nonce,
		Ciphertext: ciphertext,
	}, nil
}

func Encrypt(keyVersion uint32, key []byte, plaintext []byte, aad []byte) ([]byte, error) {
	algo, err := getAlgorithm(AES256GCM)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, algo.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("shard-protocol: nonce generation failed: %w", err)
	}

	ciphertext, err := algo.Encrypt(key, nonce, plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("shard-protocol: encrypt: %w", err)
	}

	env := &Envelope{
		Version:    V1FormatVersion,
		Algorithm: AES256GCM,
		KeyVersion: keyVersion,
		Nonce:     nonce,
		Ciphertext: ciphertext,
	}

	return env.Bytes()
}

func Decrypt(key []byte, envelopeData []byte) ([]byte, uint32, error) {
	env, err := ParseEnvelope(envelopeData)
	if err != nil {
		return nil, 0, err
	}

	algo, err := getAlgorithm(env.Algorithm)
	if err != nil {
		return nil, 0, err
	}

	plaintext, err := algo.Decrypt(key, env.Nonce, env.Ciphertext, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}

	return plaintext, env.KeyVersion, nil
}

type aesGCMAlgorithm struct{}

func (a *aesGCMAlgorithm) ID()       AlgorithmID { return AES256GCM }
func (a *aesGCMAlgorithm) NonceSize() int         { return 12 }

func (a *aesGCMAlgorithm) Encrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	return aesgcm.EncryptFromKey(key, plaintext, aad)
}

func (a *aesGCMAlgorithm) Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	return aesgcm.DecryptToKey(key, ciphertext, nonce, aad)
}

func init() {
	RegisterAlgorithm(&aesGCMAlgorithm{})
}

var _ Algorithm = (*aesGCMAlgorithm)(nil)

func EncryptWithAAD(keyVersion uint32, key, plaintext, aad []byte) ([]byte, error) {
	return Encrypt(keyVersion, key, plaintext, aad)
}
