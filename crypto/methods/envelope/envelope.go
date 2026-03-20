package envelope

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/shardhq/shard-mvp/crypto"
	"github.com/shardhq/shard-mvp/crypto/methods/aesgcm"
	"github.com/shardhq/shard-mvp/crypto/methods/registry"
)

const (
	// Magic is the 8-byte SHARD envelope magic: "SHARDENV"
	// This is the canonical wire format identifier.
	// Offset 0-7: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56 = "SHARDENV"
	// Offset 8: Version byte (currently 1), NOT part of the magic.
	MagicBytes = [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}

	// Magic is the magic value as an int64 for internal use.
	// Value: 0x5348415244454E56 = bytes "SHARDENV" in big-endian.
	Magic = int64(0x5348415244454E56)

	CurrentVersion uint8 = 1

	HeaderPrefixSize = 17

	HeaderSize = HeaderPrefixSize

	MinHeaderSize    = HeaderPrefixSize
	MinEnvelopeSize  = HeaderPrefixSize + 16

	MinNonceLen = 12
	MaxNonceLen = 32
)

var (
	ErrUnknownVersion     = errors.New("envelope: unsupported version")
	ErrUnknownAlgorithm   = errors.New("envelope: unknown algorithm ID")
	ErrMalformedEnvelope  = errors.New("envelope: malformed")
	ErrWrongMagic         = errors.New("envelope: wrong magic bytes")
	ErrTruncated          = errors.New("envelope: truncated data")
	ErrCiphertextTooShort = errors.New("envelope: ciphertext too short")
	ErrInvalidNonceLen    = errors.New("envelope: nonce length outside valid range")
	ErrMissingNonce       = errors.New("envelope: nonce is required")
)

var (
	globalRegistry     *registry.Registry
	globalRegistryOnce sync.Once
)

func getRegistry() *registry.Registry {
	globalRegistryOnce.Do(func() {
		globalRegistry = registry.New()
		aesgcm.Register()
	})
	return globalRegistry
}

func nonceLen(n []byte, v any) int {
	if m, ok := v.(interface{ Info() crypto.Info }); ok {
		return m.Info().NonceSize
	}
	return len(n)
}

type Header struct {
	Version     uint8
	AlgorithmID uint16
	KeyVersion  uint32
	NonceLen    uint16
}

func (h Header) Bytes() []byte {
	buf := make([]byte, HeaderPrefixSize)
	copy(buf[0:8], MagicBytes[:])
	buf[8] = h.Version
	WriteUint16(buf, h.AlgorithmID, 9)
	WriteUint32(buf, h.KeyVersion, 11)
	WriteUint16(buf, h.NonceLen, 15)
	return buf
}

func ParseHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderPrefixSize {
		return Header{}, ErrMalformedEnvelope
	}

	magic := ReadBigInt64(raw, 0)
	if magic != Magic {
		return Header{}, ErrWrongMagic
	}

	version := raw[8]
	if version != CurrentVersion {
		return Header{}, ErrUnknownVersion
	}

	algorithmID := ReadUint16(raw, 9)
	keyVersion := ReadUint32(raw, 11)
	nonceLen := ReadUint16(raw, 15)

	if nonceLen < MinNonceLen || nonceLen > MaxNonceLen {
		return Header{}, fmt.Errorf("%w: got %d, valid range [%d, %d]", ErrInvalidNonceLen, nonceLen, MinNonceLen, MaxNonceLen)
	}

	if len(raw) < HeaderPrefixSize+int(nonceLen) {
		return Header{}, ErrTruncated
	}

	return Header{
		Version:     version,
		AlgorithmID: algorithmID,
		KeyVersion:  keyVersion,
		NonceLen:    nonceLen,
	}, nil
}

type Envelope struct {
	Header
	Nonce      []byte
	Ciphertext []byte
}

func (e Envelope) Bytes() []byte {
	totalSize := HeaderPrefixSize + len(e.Nonce) + len(e.Ciphertext)
	buf := make([]byte, totalSize)

	offset := 0
	copy(buf[offset:offset+HeaderPrefixSize], e.Header.Bytes())
	offset += HeaderPrefixSize

	copy(buf[offset:offset+len(e.Nonce)], e.Nonce)
	offset += len(e.Nonce)

	copy(buf[offset:], e.Ciphertext)

	return buf
}

func Parse(raw []byte) (*Envelope, error) {
	if len(raw) < MinEnvelopeSize {
		return nil, ErrMalformedEnvelope
	}

	h, err := ParseHeader(raw)
	if err != nil {
		return nil, err
	}

	nonceStart := HeaderPrefixSize
	nonceEnd := nonceStart + int(h.NonceLen)
	if len(raw) < nonceEnd {
		return nil, ErrTruncated
	}

	ciphertextStart := nonceEnd
	ciphertextEnd := len(raw)
	if ciphertextEnd-ciphertextStart < 16 {
		return nil, ErrCiphertextTooShort
	}

	return &Envelope{
		Header:     h,
		Nonce:      raw[nonceStart:nonceEnd],
		Ciphertext: raw[ciphertextStart:ciphertextEnd],
	}, nil
}

func Encrypt(key []byte, keyVersion int, methodID uint16, plaintext, aad []byte) ([]byte, error) {
	reg := getRegistry()
	v, ok := reg.Get(uint16(methodID))
	if !ok {
		return nil, fmt.Errorf("%w: 0x%04X", ErrUnknownAlgorithm, methodID)
	}

	enc, ok := v.(crypto.EncrypterFromKey)
	if !ok {
		return nil, fmt.Errorf("method 0x%04X does not implement EncrypterFromKey", methodID)
	}

	ciphertext, nonce, err := enc.EncryptFromKey(key, plaintext, aad)
	if err != nil {
		return nil, err
	}

	ciphertextWithoutNonce := ciphertext[nonceLen(nonce, v):]

	h := Header{
		Version:     CurrentVersion,
		AlgorithmID: methodID,
		KeyVersion:  uint32(keyVersion),
		NonceLen:    uint16(len(nonce)),
	}

	e := Envelope{
		Header:     h,
		Nonce:      nonce,
		Ciphertext: ciphertextWithoutNonce,
	}

	return e.Bytes(), nil
}

func Decrypt(key []byte, raw []byte, aad []byte) ([]byte, int, error) {
	if len(raw) < MinEnvelopeSize {
		return nil, 0, ErrMalformedEnvelope
	}

	magic := ReadBigInt64(raw, 0)
	if magic != Magic {
		return nil, 0, ErrWrongMagic
	}

	version := raw[8]
	if version != CurrentVersion {
		return nil, 0, ErrUnknownVersion
	}

	algorithmID := ReadUint16(raw, 9)
	keyVersion := ReadUint32(raw, 11)
	nonceLen := ReadUint16(raw, 15)

	if nonceLen < MinNonceLen || nonceLen > MaxNonceLen {
		return nil, 0, fmt.Errorf("%w: got %d", ErrInvalidNonceLen, nonceLen)
	}

	nonceStart := HeaderPrefixSize
	nonceEnd := nonceStart + int(nonceLen)
	if len(raw) < nonceEnd {
		return nil, 0, ErrTruncated
	}

	ciphertextStart := nonceEnd
	if len(raw) < ciphertextStart+16 {
		return nil, 0, ErrCiphertextTooShort
	}

	nonce := raw[nonceStart:nonceEnd]
	ciphertext := raw[ciphertextStart:]

	reg := getRegistry()
	v, ok := reg.Get(uint16(algorithmID))
	if !ok {
		return nil, 0, fmt.Errorf("%w: 0x%04X", ErrUnknownAlgorithm, algorithmID)
	}

	dec, ok := v.(crypto.DecrypterFromKey)
	if !ok {
		return nil, 0, fmt.Errorf("method 0x%04X does not implement DecrypterFromKey", algorithmID)
	}

	plaintext, err := dec.DecryptToKey(key, ciphertext, nonce, aad)
	if err != nil {
		return nil, 0, err
	}

	return plaintext, int(keyVersion), nil
}

func EncryptStreaming(key []byte, keyVersion int, methodID uint16, plaintext io.Reader, aad []byte) (io.Reader, error) {
	reg := getRegistry()
	v, ok := reg.Get(uint16(methodID))
	if !ok {
		return nil, fmt.Errorf("%w: 0x%04X", ErrUnknownAlgorithm, methodID)
	}

	sealer, ok := v.(crypto.SealerUnsealer)
	if !ok {
		return nil, fmt.Errorf("method 0x%04X does not implement SealerUnsealer", methodID)
	}

	data, err := io.ReadAll(plaintext)
	if err != nil {
		return nil, err
	}

	ciphertext, err := sealer.Seal(data, aad)
	if err != nil {
		return nil, err
	}

	info := v.(interface{ Info() crypto.Info }).Info()
	nonceLen := info.NonceSize

	var nonce []byte
	var ciphertextWithoutNonce []byte
	if nonceLen > 0 {
		nonce = ciphertext[:nonceLen]
		ciphertextWithoutNonce = ciphertext[nonceLen:]
	} else {
		ciphertextWithoutNonce = ciphertext
	}

	h := Header{
		Version:     CurrentVersion,
		AlgorithmID: methodID,
		KeyVersion:  uint32(keyVersion),
		NonceLen:    uint16(nonceLen),
	}

	e := Envelope{
		Header:     h,
		Nonce:      nonce,
		Ciphertext: ciphertextWithoutNonce,
	}

	return bytes.NewReader(e.Bytes()), nil
}

func DecryptStreaming(key []byte, raw io.Reader, aad []byte) ([]byte, int, error) {
	data, err := io.ReadAll(raw)
	if err != nil {
		return nil, 0, err
	}
	return DecryptStreamingBytes(key, data, aad)
}

func DecryptStreamingBytes(key []byte, raw []byte, aad []byte) ([]byte, int, error) {
	if len(raw) < MinEnvelopeSize {
		return nil, 0, ErrMalformedEnvelope
	}

	magic := ReadBigInt64(raw, 0)
	if magic != Magic {
		return nil, 0, ErrWrongMagic
	}

	version := raw[8]
	if version != CurrentVersion {
		return nil, 0, ErrUnknownVersion
	}

	algorithmID := ReadUint16(raw, 9)
	keyVersion := ReadUint32(raw, 11)
	nonceLen := ReadUint16(raw, 15)

	if nonceLen < MinNonceLen || nonceLen > MaxNonceLen {
		return nil, 0, fmt.Errorf("%w: got %d", ErrInvalidNonceLen, nonceLen)
	}

	nonceStart := HeaderPrefixSize
	nonceEnd := nonceStart + int(nonceLen)
	if len(raw) < nonceEnd {
		return nil, 0, ErrTruncated
	}

	nonce := raw[nonceStart:nonceEnd]
	ciphertextStart := nonceEnd
	if len(raw) < ciphertextStart+16 {
		return nil, 0, ErrCiphertextTooShort
	}
	ciphertext := raw[ciphertextStart:]

	ciphertextForUnseal := append(nonce, ciphertext...)

	reg := getRegistry()
	v, ok := reg.Get(uint16(algorithmID))
	if !ok {
		return nil, 0, fmt.Errorf("%w: 0x%04X", ErrUnknownAlgorithm, algorithmID)
	}

	sealer, ok := v.(crypto.SealerUnsealer)
	if !ok {
		return nil, 0, fmt.Errorf("method 0x%04X does not implement SealerUnsealer", algorithmID)
	}

	plaintext, err := sealer.Unseal(ciphertextForUnseal, aad)
	if err != nil {
		return nil, 0, err
	}

	return plaintext, int(keyVersion), nil
}

func RegisterMethod(id uint16, impl any) {
	getRegistry().Register(id, impl)
}

func serializeHeader(h Header) []byte {
	buf := make([]byte, HeaderPrefixSize)
	copy(buf[0:8], MagicBytes[:])
	buf[8] = h.Version
	WriteUint16(buf, h.AlgorithmID, 9)
	WriteUint32(buf, h.KeyVersion, 11)
	WriteUint16(buf, h.NonceLen, 15)
	return buf
}

func WriteBigInt64(buf []byte, val int64, offset int) {
	v := val
	for i := 7; i >= 0; i-- {
		buf[offset+i] = byte(v & 0xff)
		v >>= 8
	}
}

func ReadBigInt64(buf []byte, offset int) int64 {
	var val int64
	for i := 0; i < 8; i++ {
		val = (val << 8) | int64(buf[offset+i])
	}
	return val
}

func WriteUint16(buf []byte, val uint16, offset int) {
	binary.BigEndian.PutUint16(buf[offset:], val)
}

func ReadUint16(buf []byte, offset int) uint16 {
	return binary.BigEndian.Uint16(buf[offset:])
}

func WriteUint32(buf []byte, val uint32, offset int) {
	binary.BigEndian.PutUint32(buf[offset:], val)
}

func ReadUint32(buf []byte, offset int) uint32 {
	return binary.BigEndian.Uint32(buf[offset:])
}
